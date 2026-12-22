"""The virtual boards sit behind the gateway and can never influence it."""

import json
import random

import pytest

from sentinel.facts import find_problem
from sentinel.home import CAMERA_LOGIN, LOCK_LOGIN
from sentinel.network import Request

from conftest import Visitor
from test_agent import case_of


def items(state, board=None, command=None):
    return [
        i
        for i in state["boards"]["items"]
        if board in (None, i["board"]) and command in (None, i["command"])
    ]


def event(visitor, seq):
    return visitor.get(f"/api/events/{seq}").json()


def without_boards(state):
    """What the defence decided and showed, without times and random addresses."""
    ips = {d["ip"]: d["key"] for d in state["home"]}
    return {
        "scores": [(i["score"], i["severity"], i["title"]) for i in state["incidents"]],
        "actions": [(a["kind"], a["status"], a["score"], ips[a["source_ip"]]) for a in state["actions"]],
        "events": [
            (e["origin"], ips.get(e["src_ip"]), ips.get(e["dst_ip"]), e["path"], e["decision"], e["outcome"], e["status"])
            for e in state["events"]
            if e["origin"] == "home"
        ],
    }


# The owner and the fake key


def test_the_owner_opens_the_lock_through_the_gateway(visitor):
    state = visitor.scenario("door")
    [item] = items(state, "lock", "UNLOCK")
    assert item["key"] == state["boards"]["pair"]
    recorded = event(visitor, item["event"])
    assert (recorded["path"], recorded["status"], recorded["auth"]) == ("/unlock", 200, "accepted")
    assert (recorded["origin"], recorded["decision"], recorded["username"]) == ("home", "allow", "owner")
    assert state["incidents"] == [] and state["actions"] == []


def test_the_fake_key_never_matches_the_lock(visitor):
    state = visitor.attack()
    [item] = items(state, "lock", "UNLOCK")
    assert item["key"] != state["boards"]["pair"]
    recorded = event(visitor, item["event"])
    assert (recorded["status"], recorded["auth"], recorded["decision"]) == (401, "rejected", "allow")


def test_a_fake_key_on_the_owners_phone_does_not_match_either(visitor):
    state = visitor.scenario("phone")
    unlocks = items(state, "lock", "UNLOCK")
    assert unlocks and all(i["key"] != state["boards"]["pair"] for i in unlocks)


@pytest.mark.parametrize(
    "request_",
    [
        Request("POST", "/unlock"),
        Request("POST", "/unlock", "owner", "wrong"),
        Request("POST", "/unlock", "admin", LOCK_LOGIN[1]),
        Request("POST", "/unlock", token=LOCK_LOGIN[1]),
        Request("POST", "/unlock", "owner", None),
        Request("POST", "/unlock", "", "owner" + LOCK_LOGIN[1]),
    ],
)
def test_only_the_owners_exact_login_matches(visitor, request_):
    home = visitor.lab.home
    reply = home.link("hub").request(home.ip("lock"), 443, request_, tls=True)
    assert reply.response.status == 401
    state = visitor.scenario("guest")
    [item] = items(state, "lock", "UNLOCK")
    assert item["key"] not in (None, state["boards"]["pair"])


def test_the_owners_login_with_a_token_added_opens_no_board(visitor):
    """The lock accepts the login. The board sees another key and stays shut, which is the safe side."""
    home = visitor.lab.home
    request = Request("POST", "/unlock", *LOCK_LOGIN, token="x")
    home.link("hub").request(home.ip("lock"), 443, request, tls=True)
    state = visitor.scenario("guest")
    assert items(state, "lock", "UNLOCK")[0]["key"] != state["boards"]["pair"]


# Blocked and diverted requests


def test_blocked_requests_never_reach_a_board(visitor):
    before = visitor.attack()
    assert any(a["kind"] == "block" and a["status"] == "active" for a in before["actions"])
    last = before["events"][-1]["seq"]
    home, attacker = visitor.lab.home, visitor.lab.home.link("attacker")
    for request in (Request("POST", "/unlock", *LOCK_LOGIN), Request("GET", "/status")):
        assert attacker.request(home.ip("lock"), 443, request, tls=True).outcome == "timeout"
    attacker.request(home.ip("bulb"), 80, Request("POST", "/toggle"), tls=False)
    for camera in ("camera", "decoy_camera"):
        attacker.request(home.ip(camera), 80, Request("GET", "/snapshot", *CAMERA_LOGIN), tls=False)
    after = visitor.attack("token")
    stopped = [e for e in after["events"] if e["seq"] > last and e["src_ip"] == home.ip("attacker")]
    assert len(stopped) >= 6 and all(e["decision"] == "block" for e in stopped)
    assert after["boards"] == before["boards"]


def test_every_item_comes_from_a_recorded_and_delivered_event(visitor):
    visitor.scenario("door")
    visitor.scenario("guest")
    visitor.scenario("phone")
    visitor.attack()
    state = visitor.attack("token")
    address = {d["key"]: d["ip"] for d in state["home"]}
    assert len(items(state)) > 10
    for item in items(state):
        recorded = event(visitor, item["event"])
        assert recorded["outcome"] == "answered" and recorded["protocol"] == "http"
        assert recorded["decision"] in ("allow", "divert")
        assert address[item["board"]] == (recorded["diverted_to"] or recorded["dst_ip"])


def test_diverted_requests_reach_only_the_fake_camera(visitor):
    visitor.attack("scan", "password", "files")
    home = visitor.lab.home
    before = visitor.state()
    assert any(a["kind"] == "divert" and a["status"] == "active" for a in before["actions"])
    reply = home.link("attacker").request(
        home.ip("camera"), 80, Request("GET", "/snapshot", *CAMERA_LOGIN), tls=False
    )
    after = visitor.scenario("guest")
    recorded = event(visitor, reply.seq)
    assert (recorded["decision"], recorded["dst_ip"]) == ("divert", home.ip("camera"))
    assert [i["board"] for i in items(after) if i["event"] == reply.seq] == ["decoy_camera"]
    assert after["boards"]["reached"]["camera"] == before["boards"]["reached"]["camera"]


def test_a_request_to_a_device_that_is_unplugged_reaches_no_board(visitor):
    before = visitor.plug("lock", False)["boards"]
    after = visitor.scenario("door")
    assert after["boards"] == before
    assert after["events"][-1]["outcome"] == "timeout"


# Keys, labs and reports


def test_no_raw_key_or_password_is_sent(visitor):
    visitor.scenario("door")
    visitor.scenario("phone")
    visitor.attack()
    text = json.dumps(visitor.state()["boards"])
    tokens = {t for t in (visitor.lab.world.attacker._token,) if t}
    assert tokens
    for secret in (*tokens, LOCK_LOGIN[1], CAMERA_LOGIN[1] + '"'):
        assert secret not in text
    for item in visitor.state()["boards"]["items"]:
        assert set(item) == {"event", "board", "command", "key"}
        assert (item["key"] is not None) == (item["command"] == "UNLOCK")
        assert item["key"] is None or (len(item["key"]) == 12 and int(item["key"], 16) >= 0)


def test_labs_have_separate_queues_and_keys(make_api):
    app, api = make_api()
    one, two = Visitor(app, api), Visitor(app, api)
    untouched = two.state()["boards"]
    opened = one.scenario("door")["boards"]
    assert two.state()["boards"] == untouched
    assert opened["pair"] != untouched["pair"]
    assert two.scenario("door")["boards"]["pair"] == untouched["pair"]


def test_a_reset_starts_a_new_queue_with_a_new_key(visitor):
    old = visitor.scenario("door")["boards"]
    new = visitor.post("/api/session/reset").json()["boards"]
    assert new["pair"] != old["pair"]
    assert new["reached"]["lock"] == 0 and not [i for i in new["items"] if i["command"] == "UNLOCK"]


def test_a_forged_board_report_changes_nothing(visitor):
    visitor.attack()
    before = visitor.state()
    report = {"board": "lock", "event": 1, "line": "OK 1 OPEN", "decision": "allow", "score": 0}
    for path in ("/api/boards", "/api/boards/lock", "/api/boards/lock/report", "/api/hardware", "/api/state"):
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            answer = visitor.api.request(method, path, headers=visitor.headers, json=report)
            assert answer.status_code in (404, 405)
    # A report hidden in a request that does exist is not read either.
    visitor.api.request("GET", "/api/state", headers=visitor.headers, params={"boards": "OK 1 OPEN"})
    after = visitor.state()
    changing = {"expires_at"}
    assert {k: v for k, v in after.items() if k not in changing} == {
        k: v for k, v in before.items() if k not in changing
    }


def test_the_server_offers_no_way_to_report_from_a_board(visitor):
    paths = visitor.app.openapi()["paths"]
    assert not [p for p in paths if "board" in p or "hardware" in p]


def test_only_new_items_are_sent_after_the_first_read(visitor):
    first = visitor.scenario("door")
    last = first["events"][-1]["seq"]
    assert visitor.get(f"/api/state?after={last}").json()["boards"]["items"] == []
    visitor.scenario("door")
    [item] = visitor.get(f"/api/state?after={last}").json()["boards"]["items"]
    assert item["command"] == "UNLOCK" and item["event"] > last


def test_the_queue_does_not_grow_without_end(visitor):
    home = visitor.lab.home
    for _ in range(300):
        home.link("hub").request(home.ip("lock"), 443, Request("POST", "/unlock", token="x"), tls=True)
    boards = visitor.scenario("guest")["boards"]
    assert len(boards["items"]) == 200 and boards["reached"]["lock"] == 300


# The rest of SENTINEL does not need the boards


def test_defence_is_the_same_when_the_board_queue_is_broken(make_api, monkeypatch):
    app, api = make_api()
    # The same addresses in both labs, so that only the boards differ.
    monkeypatch.setattr("sentinel.sessions.random.SystemRandom", lambda: random.Random(7))
    working, broken = Visitor(app, api), Visitor(app, api)

    def fail(_argument):
        raise RuntimeError("the boards are gone")

    monkeypatch.setattr(broken.lab.world.boards, "collect", fail)
    monkeypatch.setattr(broken.lab.world.boards, "state", fail)
    results = []
    for visitor in (working, broken):
        visitor.scenario("door")
        visitor.attack()
        results.append(without_boards(visitor.attack("token")))
    assert results[0] == results[1]
    assert working.state()["boards"] and broken.state()["boards"] is None
    assert ("block", "active") in [a[:2] for a in results[1]["actions"]]


def test_an_owner_who_is_blocked_cannot_open_the_door(visitor):
    state = visitor.scenario("phone")
    [action] = [a for a in state["actions"] if a["status"] == "pending_approval"]
    visitor.decide(action, "approve")
    before = visitor.state()["boards"]["reached"]["lock"]
    after = visitor.scenario("door")
    assert after["events"][-1]["decision"] == "block"
    assert after["boards"]["reached"]["lock"] == before


def test_defence_is_the_same_when_the_key_cannot_be_read(visitor, monkeypatch):
    """This runs while a request is being delivered, so a fault here is the most dangerous one."""

    def fail(_request):
        raise RuntimeError("the boards are gone")

    monkeypatch.setattr(visitor.lab.home.lock_keys, "read", fail)
    state = visitor.attack()
    assert ("block", "active", 80) in [(a["kind"], a["status"], a["score"]) for a in state["actions"]]
    assert not items(state, "lock", "UNLOCK")


def test_only_requests_from_the_home_are_counted(visitor):
    assert set(visitor.state()["boards"]["reached"].values()) == {0}


@pytest.mark.parametrize(
    "claim",
    [
        "The smart lock was unlocked with the honeytoken.",
        "The stolen token was accepted by the smart lock.",
        "The door was opened.",
        "{lock} accepted the login.",
    ],
)
def test_a_report_cannot_use_the_owners_door_as_proof_for_the_fake_key(visitor, claim):
    visitor.scenario("door")
    visitor.scenario("phone")
    claim = claim.format(lock=visitor.lab.home.ip("lock"))
    assert find_problem(claim, case_of(visitor))
    assert find_problem("The smart lock rejected the honeytoken.", case_of(visitor)) is None
