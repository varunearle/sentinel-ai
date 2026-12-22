"""Many visitors behind one public address, with the limits the live site uses."""

from fastapi.testclient import TestClient

from sentinel.config import Settings
from sentinel.main import create_app


def open_labs(api, count, address="203.0.113.7"):
    answers = [api.post("/api/session", headers={"x-ip": address}) for _ in range(count)]
    return [a.json()["token"] for a in answers if a.status_code == 201]


def test_forty_visitors_share_an_address_and_one_of_them_cannot_spoil_it(tmp_path):
    app = create_app(Settings(db_path=str(tmp_path / "v.db"), client_ip_header="x-ip"))
    with TestClient(app) as api:
        tokens = open_labs(api, 40)
        assert len(set(tokens)) == 40

        def poll(token):
            headers = {"x-ip": "203.0.113.7", "authorization": f"Bearer {token}"}
            return api.get("/api/state?after=100000", headers=headers).status_code

        greedy = [poll(tokens[0]) for _ in range(120)]
        assert greedy.count(429) == 120 - app.state.config.requests_per_minute_per_lab
        assert {poll(t) for t in tokens[1:]} == {200}

        # The address still has an end, and other addresses are not affected by it.
        assert len(open_labs(api, 40)) == 20
        assert len(open_labs(api, 1, "198.51.100.9")) == 1
        assert app.state.config.max_labs_per_client < app.state.config.max_labs


def test_an_owner_can_decide_when_neighbours_used_up_the_attack_steps(tmp_path):
    config = Settings(db_path=str(tmp_path / "d.db"), actions_per_minute_per_client=8)
    with TestClient(create_app(config)) as api:
        owner, other = ({"authorization": f"Bearer {t}"} for t in open_labs(api, 2))
        waiting = api.post("/api/scenario/phone", headers=owner).json()["actions"][0]
        steps = [api.post("/api/attack/scan", headers=other).status_code for _ in range(8)]
        assert steps[-1] == 429
        path = f"/api/actions/{waiting['id']}"
        assert api.post(f"{path}/approve", headers=owner).status_code == 200
        tries = [api.post(f"{path}/undo", headers=owner).status_code for _ in range(9)]
        assert tries[0] == 200 and tries[-1] == 429  # and decisions have an end too


def test_all_addresses_together_have_an_end_but_decisions_do_not_count(tmp_path):
    config = Settings(db_path=str(tmp_path / "a.db"), client_ip_header="x-ip", actions_per_minute=6)
    with TestClient(create_app(config)) as api:
        people = [
            {"x-ip": f"203.0.113.{n}", "authorization": f"Bearer {open_labs(api, 1, f'203.0.113.{n}')[0]}"}
            for n in (1, 2)
        ]
        waiting = api.post("/api/scenario/phone", headers=people[0]).json()["actions"][0]
        sent = [api.post("/api/attack/scan", headers=people[n % 2]).status_code for n in range(7)]
        assert sent == [200] * 5 + [429] * 2
        assert api.post(f"/api/actions/{waiting['id']}/approve", headers=people[0]).status_code == 200


def test_the_limits_leave_room_for_a_class_and_for_others():
    config = Settings()
    assert config.actions_per_minute_per_client >= 40 * 5  # four steps and one more scan
    assert config.actions_per_minute > config.actions_per_minute_per_client


def test_a_list_kept_in_memory_is_never_older_than_the_stored_one(tmp_path):
    app = create_app(Settings(db_path=str(tmp_path / "c.db")))
    with TestClient(app) as api:
        a, b = ({"authorization": f"Bearer {t}"} for t in open_labs(api, 2))
        api.get("/api/state", headers=b)
        for step in ("scan", "password", "files", "token"):
            shown = api.post(f"/api/attack/{step}", headers=a).json()
            store, lab = app.state.labs._store, app.state.labs.get(a["authorization"][7:])
            store._seen.clear()
            fresh = app.state.labs.state(lab, 0)
            for part in ("devices", "incidents", "honeytokens", "actions", "audit", "last_scan"):
                assert shown[part] == fresh[part], (step, part)
        assert shown["actions"] and not api.get("/api/state", headers=b).json()["actions"]
        after = api.post("/api/session/reset", headers=a).json()
        assert not after["incidents"] and not after["actions"] and not after["honeytokens"]
        assert after["devices"]
