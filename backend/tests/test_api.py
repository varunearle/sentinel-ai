"""Sessions, limits and the HTTP API."""

import time
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from sentinel.config import Settings, settings_from_env
from sentinel.main import create_app
from sentinel.sessions import LabManager, LabsFull
from sentinel.store import Store

ORIGIN = "http://localhost:3000"


@pytest.fixture
def settings(tmp_path) -> Settings:
    # Traffic is off by default so tests see only what they cause.
    return Settings(db_path=str(tmp_path / "test.db"), traffic_every_seconds=3600)


@pytest.fixture
def api(settings):
    with TestClient(create_app(settings)) as client:
        yield client


def start(api) -> dict[str, str]:
    response = api.post("/api/session")
    assert response.status_code == 201
    return {"Authorization": f"Bearer {response.json()['token']}"}


def state(api, visitor, after=0):
    return api.get("/api/state", params={"after": after}, headers=visitor).json()


def test_health(api):
    assert api.get("/api/health").json()["status"] == "ok"


def test_new_lab_is_checked_and_the_inventory_comes_from_stored_probes(api):
    visitor = start(api)
    body = state(api, visitor)
    assert len(body["home"]) == 9
    assert body["last_scan"]["number"] == 1
    assert body["last_scan"]["devices_answered"] == len(body["devices"]) == 7
    assert body["last_scan"]["probes_sent"] == len(body["events"])
    assert {e["origin"] for e in body["events"]} == {"scanner"}
    camera = next(d for d in body["devices"] if d["type"] == "camera" and not d["decoy"])
    finding = next(c for c in camera["checks"] if c["id"] == "default_password")
    event = api.get(f"/api/events/{finding['events'][0]}", headers=visitor).json()
    assert (event["dst_ip"], event["auth"]) == (camera["ip"], "accepted")


def test_visitors_cannot_see_or_change_each_others_labs(api):
    first, second = start(api), start(api)
    before = state(api, second)
    body = api.post("/api/scan", headers=first).json()
    api.post("/api/home/bulb/connection", json={"connected": False}, headers=first)
    other = state(api, second)
    assert (other["devices"], other["events"], other["last_scan"]["number"]) == (
        before["devices"], before["events"], 1
    )
    assert next(h for h in other["home"] if h["key"] == "bulb")["connected"]
    assert api.get(f"/api/events/{body['events'][-1]['seq']}", headers=second).status_code == 404


def test_unplugged_device_stays_listed_as_not_answering(api):
    visitor = start(api)
    api.post("/api/scan", headers=visitor)
    api.post("/api/home/bulb/connection", json={"connected": False}, headers=visitor)
    devices = api.post("/api/scan", headers=visitor).json()["devices"]
    assert {d["type"]: d["answered_last_scan"] for d in devices}["bulb"] is False
    assert sum(d["answered_last_scan"] for d in devices) == 6


def test_guest_phone_is_flagged_as_unregistered(api):
    visitor = start(api)
    api.post("/api/home/guest_phone/connection", json={"connected": True}, headers=visitor)
    devices = api.post("/api/scan", headers=visitor).json()["devices"]
    assert [d["hostname"] for d in devices if not d["registered"]] == ["guest-phone"]


def test_reset_clears_records_and_keeps_the_session(api):
    visitor = start(api)
    api.post("/api/scan", headers=visitor)
    api.post("/api/home/bulb/connection", json={"connected": False}, headers=visitor)
    body = api.post("/api/session/reset", headers=visitor).json()
    assert (body["last_scan"]["number"], len(body["devices"]), body["generation"]) == (1, 7, 2)
    assert len(body["events"]) == body["last_scan"]["probes_sent"]
    assert next(h for h in body["home"] if h["key"] == "bulb")["connected"]
    assert api.post("/api/scan", headers=visitor).json()["last_scan"]["number"] == 2


def test_events_after_a_number_returns_only_newer_ones(api):
    visitor = start(api)
    last = api.post("/api/scan", headers=visitor).json()["events"][-1]["seq"]
    assert state(api, visitor, last)["events"] == []
    newer = api.post("/api/scan", params={"after": last}, headers=visitor).json()["events"]
    assert newer[0]["seq"] == last + 1


@pytest.mark.parametrize(
    "headers", [{}, {"Authorization": "Bearer wrong"}, {"Authorization": "Basic abc"}]
)
def test_every_lab_route_needs_a_valid_token(api, headers):
    calls = [
        ("GET", "/api/state"),
        ("GET", "/api/events/1"),
        ("POST", "/api/scan"),
        ("POST", "/api/session/reset"),
        ("DELETE", "/api/session"),
    ]
    for method, path in calls:
        response = api.request(method, path, headers=headers)
        assert (response.status_code, response.json()["error"]["code"]) == (401, "session_ended")


def test_deleted_session_stops_working(api):
    visitor = start(api)
    assert api.delete("/api/session", headers=visitor).status_code == 204
    assert api.get("/api/state", headers=visitor).status_code == 401


def test_bad_input_is_refused_without_details(api):
    visitor = start(api)
    url = "/api/home/bulb/connection"
    assert api.post(url, json={"connected": "yes"}, headers=visitor).status_code == 422
    assert api.post(url, json={"connected": True, "x": 1}, headers=visitor).status_code == 422
    assert api.post(url, content=b"x" * 5000, headers=visitor).status_code == 413
    assert api.post("/api/home/nope/connection", json={"connected": True}, headers=visitor).status_code == 404
    assert api.get("/api/state", params={"after": -1}, headers=visitor).status_code == 422
    assert api.get("/api/events/0", headers=visitor).json() == {
        "error": {"code": "invalid_request", "message": "The request is not valid."}
    }


def test_chunked_bodies_are_refused(api):
    response = api.post("/api/session", content=iter([b"x" * 10]))
    assert response.status_code == 413


def test_scan_limit(settings):
    with TestClient(create_app(replace(settings, scans_per_minute_per_lab=2))) as api:
        first, second = start(api), start(api)
        codes = [api.post("/api/scan", headers=first).status_code for _ in range(3)]
        assert codes == [200, 200, 429]
        assert api.post("/api/scan", headers=second).status_code == 200


def test_new_lab_limit_uses_the_trusted_header(settings):
    limited = replace(settings, new_labs_per_minute=1, client_ip_header="cf-connecting-ip")
    with TestClient(create_app(limited)) as api:
        def new(address):
            return api.post("/api/session", headers={"CF-Connecting-IP": address}).status_code

        assert [new("198.51.100.1"), new("198.51.100.1"), new("198.51.100.2")] == [201, 429, 201]


def test_ipv6_visitors_are_limited_by_network(settings):
    limited = replace(settings, new_labs_per_minute=1, client_ip_header="cf-connecting-ip")
    with TestClient(create_app(limited)) as api:
        def new(address):
            return api.post("/api/session", headers={"CF-Connecting-IP": address}).status_code

        assert new("2001:db8:0:1::1") == 201
        assert new("2001:db8:0:1:ffff::9") == 429
        assert new("2001:db8:0:2::1") == 201


def test_scans_are_limited_across_all_labs_of_one_address(settings):
    with TestClient(create_app(replace(settings, scans_per_minute_per_client=2))) as api:
        codes = [api.post("/api/scan", headers=start(api)).status_code for _ in range(3)]
        assert codes == [200, 200, 429]


def test_full_reads_are_limited_but_live_updates_go_on(settings):
    with TestClient(create_app(replace(settings, full_reads_per_minute_per_client=1))) as api:
        visitor = start(api)
        assert [api.get("/api/state", headers=visitor).status_code for _ in range(2)] == [200, 429]
        assert api.get("/api/state?after=1", headers=visitor).status_code == 200


def test_a_stranger_on_the_same_address_cannot_lock_out_a_lab(settings):
    with TestClient(create_app(replace(settings, anonymous_per_minute_per_client=3))) as api:
        visitor = start(api)
        codes = [api.get("/api/state").status_code for _ in range(4)]
        assert codes == [401, 401, 401, 429]
        assert api.get("/api/state", headers=visitor).status_code == 200


def test_forwarded_address_is_ignored_unless_configured(settings):
    with TestClient(create_app(replace(settings, new_labs_per_minute=1))) as api:
        codes = [
            api.post("/api/session", headers={"X-Forwarded-For": f"198.51.100.{n}"}).status_code
            for n in range(2)
        ]
        assert codes == [201, 429]


def test_only_the_configured_site_gets_cors_headers(api):
    allowed = api.get("/api/health", headers={"Origin": ORIGIN})
    refused = api.get("/api/health", headers={"Origin": "https://evil.example"})
    assert allowed.headers["access-control-allow-origin"] == ORIGIN
    assert "access-control-allow-origin" not in refused.headers
    # Errors need the header too, or the page cannot read them.
    error = api.get("/api/state", headers={"Origin": ORIGIN})
    assert error.headers["access-control-allow-origin"] == ORIGIN


def test_wildcard_origin_is_refused(monkeypatch):
    monkeypatch.setenv("ALLOWED_ORIGINS", "*")
    with pytest.raises(RuntimeError):
        settings_from_env()


def test_normal_traffic_appears_by_itself(settings):
    with TestClient(create_app(replace(settings, traffic_every_seconds=0.02))) as api:
        visitor = start(api)
        deadline = time.monotonic() + 5
        checked = state(api, visitor)["last_scan"]["probes_sent"]
        while not (events := state(api, visitor, checked)["events"]) and time.monotonic() < deadline:
            time.sleep(0.02)
        assert events and all(e["origin"] == "home" for e in events)


class FakeClock:
    now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def lab_parts(settings):
    clock, store = FakeClock(), Store(settings.db_path)
    yield settings, store, clock
    store.close()


def test_idle_labs_expire_and_their_records_go(lab_parts):
    settings, store, clock = lab_parts
    labs = LabManager(settings, store, clock)
    token, lab = labs.create("a")
    labs.scan(lab)
    clock.now += settings.idle_seconds
    labs.remove_expired()
    assert labs.get(token) is None
    assert store.events_after(lab.id, 0) == []


def test_busy_labs_still_end_at_the_maximum_age(lab_parts):
    settings, store, clock = lab_parts
    labs = LabManager(settings, store, clock)
    token, _ = labs.create("a")
    for _ in range(7):
        clock.now += settings.max_age_seconds / 8
        assert labs.get(token)
    clock.now += settings.max_age_seconds / 8
    assert labs.get(token) is None


def test_full_server_only_drops_abandoned_labs(lab_parts):
    settings, store, clock = lab_parts
    labs = LabManager(replace(settings, max_labs=2), store, clock)
    oldest, _ = labs.create("a")
    labs.create("b")
    with pytest.raises(LabsFull):
        labs.create("c")
    clock.now += settings.evictable_after_seconds
    labs.create("c")
    assert labs.get(oldest) is None
    assert len(labs) == 2


def test_one_client_cannot_take_every_lab(lab_parts):
    settings, store, clock = lab_parts
    labs = LabManager(replace(settings, max_labs_per_client=1), store, clock)
    labs.create("a")
    with pytest.raises(LabsFull):
        labs.create("a")
    labs.create("b")


def test_full_server_takes_a_slot_back_from_the_heaviest_address(lab_parts):
    settings, store, clock = lab_parts
    labs = LabManager(replace(settings, max_labs=3), store, clock)
    first, _ = labs.create("greedy")
    clock.now += 1
    tokens = [labs.create("greedy")[0] for _ in range(2)]
    newcomer, _ = labs.create("judge")
    assert labs.get(first) is None
    assert all(labs.get(t) for t in (*tokens, newcomer))
