"""Decoy, honeytokens, attacker, detection and incidents."""

import json
import random
import re
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from sentinel.config import Settings
from sentinel.deception import Honeytokens
from sentinel.detection import RULES, Detector, Expectations
from sentinel.home import CAMERA_LOGIN, UNKNOWN_SERVER_IP, Home
from sentinel.main import create_app
from sentinel.network import Event, Request, fingerprint
from sentinel.sessions import expectations_for

TOKEN = re.compile(r"lk_[0-9a-f]{32}")
BAIT = "/files/home-backup.cfg"
STEPS = ("scan", "password", "files", "token")


@pytest.fixture
def app(tmp_path):
    return create_app(
        Settings(
            db_path=str(tmp_path / "test.db"),
            traffic_every_seconds=3600,
            actions_per_minute_per_lab=1000,
            actions_per_minute_per_client=1000,
            actions_per_minute=1000,
            requests_per_minute_per_lab=1000,
            # These tests are about detection. test_defence.py covers the response.
            automatic_defence=False,
            hide_tokens=False,
        )
    )


@pytest.fixture
def api(app):
    with TestClient(app) as client:
        yield client


def start(api) -> dict[str, str]:
    return {"Authorization": f"Bearer {api.post('/api/session').json()['token']}"}


def attack(api, visitor, *steps):
    for step in steps:
        response = api.post(f"/api/attack/{step}", headers=visitor)
        assert response.status_code == 200
    return response.json()


def scenario(api, visitor, name):
    return api.post(f"/api/scenario/{name}", headers=visitor).json()


def lab_of(app, visitor):
    return app.state.labs.get(visitor["Authorization"].split()[1])


def tokens_shown(body) -> list[str]:
    return TOKEN.findall(json.dumps(body["attacker"]))


def points(incident) -> dict[str, int]:
    return {i["rule"]: i["points"] for i in incident["inputs"] if i["seen"]}


# The full attack


def test_full_attack_makes_one_incident_with_checkable_evidence(api):
    visitor = start(api)
    body = attack(api, visitor, *STEPS)
    (incident,) = body["incidents"]

    assert points(incident) == {
        "token_reuse": 0,
        "decoy_contact": 25,
        "scanning": 15,
        "failed_logins": 15,
        "unexpected": 10,
    }
    assert (incident["added_points"], incident["minimum_score"]) == (65, 80)
    assert (incident["score"], incident["severity"]) == (80, "critical")
    assert len(incident["inputs"]) == len(RULES)

    for part in (*incident["inputs"], *incident["timeline"]):
        assert len(part["events"]) == min(part["event_count"], 50)
        for seq in part["events"]:
            stored = api.get(f"/api/events/{seq}", headers=visitor).json()
            assert stored["src_ip"] in incident["sources"]

    assert incident["timeline"][0]["rule"] == "scanning"
    assert incident["timeline"][-1]["rule"] == "token_reuse"
    first_events = [t["events"][0] for t in incident["timeline"]]
    assert first_events == sorted(first_events)


def test_score_grows_step_by_step(api):
    visitor = start(api)
    scores = [attack(api, visitor, s)["incidents"][0]["score"] for s in STEPS]
    assert scores == [15, 65, 65, 80]


def test_no_event_supports_two_signals(api):
    (incident,) = attack(api, start(api), *STEPS)["incidents"]
    cited = [seq for i in incident["inputs"] for seq in i["events"]]
    assert len(cited) == len(set(cited))


def test_token_comes_from_the_decoys_file_and_the_lock_rejects_it(api):
    visitor = start(api)
    body = attack(api, visitor, *STEPS)
    (value,) = tokens_shown(body)
    (token,) = body["honeytokens"]
    assert token["hint"] == value[-4:]
    assert datetime.fromisoformat(token["created_at"]).tzinfo

    taken = api.get(f"/api/events/{token['event']}", headers=visitor).json()
    assert (taken["src_ip"], taken["path"]) == (token["source_ip"], BAIT)
    used = api.get(f"/api/events/{token['uses'][0]}", headers=visitor).json()
    assert (used["path"], used["status"], used["auth"]) == ("/unlock", 401, "rejected")
    assert used["token_sha256"] == fingerprint(value)


def test_token_value_appears_only_in_the_file_the_attacker_opened(api, app):
    body = attack(api, start(api), *STEPS)
    (value,) = tokens_shown(body)
    assert value not in json.dumps({k: v for k, v in body.items() if k != "attacker"})
    with app.state.labs._store._engine.connect() as db:
        for table in ("events", "incidents", "honeytokens"):
            rows = db.exec_driver_sql(f"select * from {table}").fetchall()
            assert rows
            assert value not in repr(rows)


# The decoy


def test_decoy_answers_like_the_real_camera_and_never_gives_itself_away():
    home = Home(random.Random(1))
    phone = home.link("owner_phone")

    def ask(key, request):
        reply = phone.request(home.ip(key), 80, request, tls=False).response
        return reply.status, dict(reply.body), reply.server

    for request in (
        Request("GET", "/info"),
        Request("GET", "/status"),
        Request("GET", "/files"),
        Request("GET", "/nothing"),
        Request("POST", "/login", "admin", "wrong"),
        Request("POST", "/login", *CAMERA_LOGIN),
        Request("GET", "/status", *CAMERA_LOGIN),
        Request("GET", "/snapshot", *CAMERA_LOGIN),
        Request("GET", "/files/motion-log.txt", *CAMERA_LOGIN),
    ):
        assert ask("camera", request) == ask("decoy_camera", request)

    for path in (BAIT, "/files/other.txt"):
        assert ask("camera", Request("GET", path)) == ask("decoy_camera", Request("GET", path))
    for path in ("/files", BAIT, "/info"):
        said = str(ask("decoy_camera", Request("GET", path, *CAMERA_LOGIN))).lower()
        assert not re.search("decoy|honey|sentinel|fake|bait|trap", said)


def test_attacker_view_never_names_the_decoy(api):
    body = attack(api, start(api), *STEPS)
    assert not re.search("decoy|honey|bait", json.dumps(body["attacker"]).lower())


def test_owner_sees_which_device_is_the_decoy(api):
    devices = api.post("/api/scan", headers=start(api)).json()["devices"]
    assert [d["hostname"] for d in devices if d["decoy"]] == ["labcam-2"]


def test_owners_own_scan_is_not_an_attack(api):
    visitor = start(api)
    for _ in range(3):
        body = api.post("/api/scan", headers=visitor).json()
    assert (body["incidents"], body["honeytokens"]) == ([], [])


# The guest and other quiet cases


@pytest.mark.parametrize(("visits", "score"), [(1, 10), (5, 15)])
def test_guest_never_causes_a_serious_incident(api, visits, score):
    visitor = start(api)
    for _ in range(visits):
        body = scenario(api, visitor, "guest")
    (incident,) = body["incidents"]
    assert (incident["score"], incident["severity"]) == (score, "monitor")


def test_guest_and_attacker_stay_separate(api):
    visitor = start(api)
    attack(api, visitor, "scan", "password")
    scenario(api, visitor, "guest")
    incidents = attack(api, visitor, "files", "token")["incidents"]
    assert [i["severity"] for i in incidents] == ["critical", "monitor"]


def test_normal_home_traffic_raises_nothing():
    home = Home(random.Random(2))
    detector = watch(home)
    for _ in range(50):
        home.run_next_routine()
    assert detector.update() is False


def test_unusual_outbound_traffic(api):
    (incident,) = scenario(api, start(api), "outbound")["incidents"]
    assert points(incident) == {"outbound": 15}
    assert incident["targets"] == [UNKNOWN_SERVER_IP]


# Tokens


def test_every_opening_gives_a_new_token(api):
    body = attack(api, start(api), "scan", "password", "files", "files", "files")
    assert len(set(tokens_shown(body))) == 3
    assert [t["number"] for t in body["honeytokens"]] == [1, 2, 3]


def test_tokens_do_not_cross_between_labs(api, app):
    first, second = start(api), start(api)
    (value,) = tokens_shown(attack(api, first, "scan", "password", "files"))
    other = attack(api, second, "scan", "password", "files")
    assert value not in json.dumps(other)

    # Even when presented by hand, another lab's token means nothing here.
    lab = lab_of(app, second)
    request = Request("POST", "/unlock", token=value)
    lab.home.link("attacker").request(lab.home.ip("lock"), 443, request, tls=True)
    lab.world.detector.update()
    (incident,) = lab.world.detector.reports()
    assert "token_reuse" not in points(incident)


def test_token_used_by_a_second_device_joins_the_first_ones_incident():
    home = Home(random.Random(3))
    detector = watch(home)
    speaker, hub = home.link("speaker"), home.link("hub")
    # The hub does something odd first, so it already has its own incident.
    hub.request(UNKNOWN_SERVER_IP, 443, Request("GET", "/collect"), tls=True)
    detector.update()
    reply = speaker.request(
        home.ip("decoy_camera"), 80, Request("GET", BAIT, *CAMERA_LOGIN), tls=False
    )
    detector.update()
    assert [r["number"] for r in detector.reports()] == [1, 2]

    value = TOKEN.search(reply.response.body["text"]).group()
    hub.request(home.ip("lock"), 443, Request("POST", "/unlock", token=value), tls=True)
    detector.update()
    (incident,) = detector.reports()
    assert set(incident["sources"]) == {speaker.ip, hub.ip}
    assert points(incident) == {"token_reuse": 0, "decoy_contact": 25, "outbound": 15}
    assert incident["score"] == 80


# Repeats, order and reset


def test_repeated_clicks_keep_one_incident_and_one_score(api):
    visitor = start(api)
    for _ in range(12):
        body = attack(api, visitor, *STEPS)
    (incident,) = body["incidents"]
    assert incident["score"] == 80
    assert len(incident["timeline"]) == 40
    assert incident["timeline_omitted"] > 0
    assert incident["timeline"][0]["rule"] == "scanning"
    assert incident["timeline"][-1]["rule"] == "token_reuse"
    assert len(body["honeytokens"]) == 12


def test_cited_events_outlive_the_storage_limit(api, monkeypatch):
    monkeypatch.setattr("sentinel.store.MAX_EVENTS_PER_LAB", 50)
    visitor = start(api)
    attack(api, visitor, *STEPS)
    (incident,) = attack(api, visitor, "scan", "scan")["incidents"]
    cited = {s for p in (*incident["inputs"], *incident["timeline"]) for s in p["events"]}
    assert all(api.get(f"/api/events/{s}", headers=visitor).status_code == 200 for s in cited)


@pytest.mark.parametrize("step", ["password", "files", "token"])
def test_a_step_without_its_groundwork_sends_nothing(api, step):
    body = attack(api, start(api), step)
    sent = [e for e in body["events"] if e["origin"] != "scanner"]
    assert (sent, body["incidents"], body["honeytokens"]) == ([], [], [])
    assert len(body["attacker"]["log"][0]["lines"]) == 1


def test_steps_in_the_wrong_order_do_not_break_the_attack(api):
    order = ("token", "files", "scan", "token", "password", "scan", "files", "token")
    (incident,) = attack(api, start(api), *order)["incidents"]
    assert incident["score"] == 80


def test_unplugged_devices_during_an_attack(api):
    visitor = start(api)
    attack(api, visitor, "scan", "password")
    for key in ("camera", "decoy_camera", "lock"):
        api.post(f"/api/home/{key}/connection", json={"connected": False}, headers=visitor)
    assert attack(api, visitor, "files", "token")["honeytokens"] == []


def test_requests_that_never_arrive_are_not_contact(api):
    visitor = start(api)
    attack(api, visitor, "scan")
    for key in ("decoy_camera", "camera", "lock", "hub", "speaker", "bulb"):
        api.post(f"/api/home/{key}/connection", json={"connected": False}, headers=visitor)
    (incident,) = attack(api, visitor, "password")["incidents"]
    assert points(incident) == {"scanning": 15}
    assert len(scenario(api, visitor, "guest")["incidents"]) == 1


def test_used_token_stays_listed_with_its_evidence(api, monkeypatch):
    monkeypatch.setattr("sentinel.store.MAX_EVENTS_PER_LAB", 50)
    visitor = start(api)
    attack(api, visitor, *STEPS)
    tokens = attack(api, visitor, *["files"] * 25)["honeytokens"]
    assert len(tokens) == 20
    assert [t["number"] for t in tokens if t["uses"]] == [1]
    for seq in (s for t in tokens for s in (t["event"], *t["uses"])):
        assert api.get(f"/api/events/{seq}", headers=visitor).status_code == 200


def test_reset_during_an_attack_starts_clean(api, app):
    visitor = start(api)
    (value,) = tokens_shown(attack(api, visitor, "scan", "password", "files"))
    body = api.post("/api/session/reset", headers=visitor).json()
    assert (body["incidents"], body["honeytokens"]) == ([], [])
    assert {e["origin"] for e in body["events"]} == {"scanner"}  # only the new home's own check
    assert body["attacker"]["log"] == []
    assert [s for s, ready in body["attacker"]["ready"].items() if ready] == ["scan"]

    # Continuing where it stopped does nothing, and the old token is unknown.
    assert attack(api, visitor, "token")["incidents"] == []
    assert lab_of(app, visitor).home.honeytokens.find(fingerprint(value)) is None
    assert attack(api, visitor, *STEPS)["incidents"][0]["score"] == 80


def test_only_the_fixed_steps_exist(api):
    visitor = start(api)
    for path in ("/api/attack/rm", "/api/scenario/x"):
        assert api.post(path, headers=visitor).status_code == 422
    for path in ("/api/attack/scan", "/api/scenario/guest"):
        assert api.post(path).status_code == 401


def test_attack_steps_are_rate_limited(tmp_path):
    settings = Settings(
        db_path=str(tmp_path / "t.db"), traffic_every_seconds=3600, actions_per_minute_per_lab=2
    )
    with TestClient(create_app(settings)) as api:
        visitor = start(api)
        codes = [api.post("/api/attack/scan", headers=visitor).status_code for _ in range(3)]
        assert codes == [200, 200, 429]


# Rules on their own


def watch(home: Home) -> Detector:
    detector = Detector(expectations_for(home), home.honeytokens)
    home.gateway.on_event = detector.observe
    return detector


def make_event(seq: int, seconds: float, **changes) -> Event:
    event = Event(
        seq=seq,
        ts=(datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=seconds)).isoformat(),
        origin="home",
        src_ip="10.20.0.9",
        dst_ip="10.20.0.5",
        protocol="http",
        port=443,
        tls=True,
        method="POST",
        path="/login",
        username="owner",
        auth="rejected",
        outcome="answered",
        status=401,
    )
    return replace(event, **changes)


def rules_seen(events) -> set[str]:
    pairs = frozenset({("10.20.0.9", "10.20.0.5")})
    nothing = frozenset()
    detector = Detector(Expectations(pairs, nothing, nothing, nothing), Honeytokens())
    for event in events:
        detector.observe(event)
    detector.update()
    return {rule for report in detector.reports() for rule in points(report)}


@pytest.mark.parametrize(
    ("count", "gap", "expected"),
    [(4, 1, set()), (5, 1, {"failed_logins"}), (5, 30, {"failed_logins"}), (20, 31, set())],
)
def test_failed_login_threshold_and_window(count, gap, expected):
    assert rules_seen([make_event(n + 1, n * gap) for n in range(count)]) == expected


@pytest.mark.parametrize(
    ("count", "gap", "expected"), [(9, 1, set()), (10, 1, {"scanning"}), (30, 7, set())]
)
def test_scan_threshold_and_window(count, gap, expected):
    probes = [
        make_event(
            n + 1, n * gap, protocol="ping", dst_ip=f"10.20.0.{n + 10}", auth="none", path=None
        )
        for n in range(count)
    ]
    assert rules_seen(probes) == expected


def test_a_sender_cannot_forge_its_source_to_blame_another():
    home = Home(random.Random(4))
    detector = watch(home)
    speaker = home.link("speaker")
    forged = Request("GET", BAIT, *CAMERA_LOGIN, source_ip=home.ip("hub"), event_seq=999)
    speaker.request(home.ip("decoy_camera"), 80, forged, tls=False)
    detector.update()
    assert detector.reports()[0]["sources"] == [speaker.ip]
    assert home.honeytokens.issued_in(1).source_ip == speaker.ip


def test_policy_hook_sees_every_request_before_delivery():
    home = Home(random.Random(5))
    phone = home.link("owner_phone")
    seen = []

    def policy(passage):
        already_delivered = home.honeytokens.issued_in(1) is not None
        seen.append((passage.src_ip, passage.path, already_delivered))
        return "allow"

    home.gateway.policy = policy
    request = Request("GET", BAIT, *CAMERA_LOGIN)
    phone.request(home.ip("decoy_camera"), 80, request, tls=False)
    assert seen == [(phone.ip, BAIT, False)]
    assert home.honeytokens.issued_in(1) is not None
