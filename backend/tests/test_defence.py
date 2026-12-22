"""Divert, block, verify, approve, reject, undo, expiry and the audit log."""

import json
import random
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta

import pytest
from conftest import STEPS, Visitor

from sentinel.checks import DEFAULT_LOGINS
from sentinel.defence import BLOCK_SECONDS, RECOMMENDATIONS, TRANSITIONS
from sentinel.detection import response_level
from sentinel.home import CAMERA_LOGIN, Home
from sentinel.network import Divert, Request

BAIT = "/files/home-backup.cfg"
TOKEN = re.compile(r"lk_[0-9a-f]{32}")


def send(visitor, key, target, request, port=80, tls=False):
    home = visitor.lab.home
    return home.link(key).request(home.ip(target), port, request, tls=tls)


def sent_by(body, ip, origin="home"):
    return [e for e in body["events"] if e["src_ip"] == ip and e["origin"] == origin]


def newest(body, kind):
    return next(a for a in body["actions"] if a["kind"] == kind)


def steps_of(body, action):
    """The audit steps of one action, oldest first."""
    return [e["step"] for e in reversed(body["audit"]) if e["action"] == action["number"]]


# Response levels


@pytest.mark.parametrize(
    ("score", "level"),
    [(0, "monitor"), (24, "monitor"), (25, "alert"), (49, "alert"), (50, "divert"),
     (79, "divert"), (80, "block"), (100, "block")],
)
def test_response_levels(score, level):
    assert response_level(score) == level


def test_scanning_alone_changes_nothing(visitor):
    body = visitor.attack("scan")
    assert (body["actions"], body["audit"]) == ([], [])
    assert visitor.defence.policy_state() == {}


# Divert


def test_medium_risk_diverts_the_camera_to_the_decoy(visitor):
    body = visitor.attack("scan", "password")
    (action,) = body["actions"]
    assert (action["kind"], action["status"]) == ("divert", "active")
    assert (action["household"], action["expires_at"]) == (False, None)
    assert 50 <= action["score"] < 80

    home = visitor.lab.home
    body = visitor.attack("files")
    to_camera = [e for e in sent_by(body, home.ip("attacker")) if e["dst_ip"] == home.ip("camera")]
    diverted = [e for e in to_camera if e["path"] and e["path"].startswith("/files")]
    assert diverted
    for event in diverted:
        assert (event["decision"], event["diverted_to"]) == ("divert", home.ip("decoy_camera"))
    assert newest(body, "divert")["stopped"] >= len(diverted)


def test_a_diverted_sender_sees_no_difference(visitor):
    home = visitor.lab.home
    request = Request("GET", "/files/motion-log.txt", *CAMERA_LOGIN)
    home.set_connected("attacker", True)
    before = send(visitor, "attacker", "camera", request)
    visitor.attack("scan", "password")
    after = send(visitor, "attacker", "camera", request)
    assert visitor.lab.home.gateway.just_recorded(after.seq).decision == "divert"
    assert (after.outcome, after.mac, after.response) == (before.outcome, before.mac, before.response)


def test_the_real_camera_never_receives_a_diverted_request(visitor):
    home = visitor.lab.home
    visitor.attack("scan", "password")
    received = []
    service = home.hosts["camera"].services[0]
    original = service.handler
    object.__setattr__(service, "handler", lambda r: received.append(r) or original(r))
    visitor.attack("files", "password")
    assert received == []
    send(visitor, "owner_phone", "camera", Request("GET", "/snapshot", *CAMERA_LOGIN))
    assert len(received) == 1  # everybody else still reaches it


def test_diversion_alone_never_raises_the_score_to_a_block(visitor):
    visitor.attack("scan", "password", "files", "files", "password", "files")
    assert [k for k, _ in visitor.defence.policy_state().values()] == ["divert"]


def test_token_is_caught_even_when_the_request_would_be_diverted(visitor):
    body = visitor.attack("scan", "password", "files")
    value = TOKEN.findall(json.dumps(body["attacker"]))[0]
    send(visitor, "attacker", "camera", Request("GET", "/status", token=value))
    assert [k for k, _ in visitor.defence.policy_state().values()] == ["block"]


def test_diversion_without_a_decoy_is_not_called_a_success(visitor):
    visitor.attack("scan", "password")
    body = visitor.plug("decoy_camera", False)
    (action,) = body["actions"]
    assert action["status"] == "unconfirmed"
    assert action["checks"][-1]["actual"] == "no answer from the decoy"
    # It still never falls through to the real camera.
    assert not send(visitor, "attacker", "camera", Request("GET", "/info")).answered
    (action,) = visitor.plug("decoy_camera", True)["actions"]
    assert action["status"] == "active"


# Block


def test_token_reuse_blocks_an_unknown_source_before_any_device(visitor):
    body = visitor.attack()
    block, divert = newest(body, "block"), newest(body, "divert")
    assert (block["status"], divert["status"]) == ("active", "replaced")
    start = datetime.fromisoformat(block["enforced_at"])
    length = datetime.fromisoformat(block["expires_at"]) - start
    assert abs(length - timedelta(seconds=BLOCK_SECONDS)) < timedelta(seconds=1)

    home, reached = visitor.lab.home, []
    for host in home.hosts.values():
        for service in host.services:
            object.__setattr__(service, "handler", lambda r: reached.append(r))
    last = body["events"][-1]["seq"]
    body = visitor.attack()
    after = [e for e in sent_by(body, home.ip("attacker")) if e["seq"] > last]
    assert len(after) > 50
    assert {(e["decision"], e["outcome"], e["status"]) for e in after} == {("block", "blocked", None)}
    assert reached == []


def test_the_owner_and_the_hub_keep_working_during_a_block(visitor):
    visitor.attack()
    for key in ("owner_phone", "hub"):
        assert send(visitor, key, "camera", Request("GET", "/snapshot", *CAMERA_LOGIN)).answered


def test_repeated_requests_never_extend_a_block(visitor):
    first = newest(visitor.attack(), "block")
    for _ in range(3):
        body = visitor.attack()
    again = newest(body, "block")
    assert (again["id"], again["expires_at"]) == (first["id"], first["expires_at"])
    assert again["stopped"] > 0
    assert len(body["actions"]) == 2


def test_time_to_block_is_measured_with_a_clock_that_never_jumps(visitor, monkeypatch):
    """The computer's clock may be set back at any moment. The durations must not notice."""
    days = iter(range(100_000))
    monkeypatch.setattr(
        "sentinel.defence.now_iso", lambda: f"{2020 - next(days) % 9}-01-01T00:00:00.000000+00:00"
    )
    started = time.perf_counter_ns()
    timing = newest(visitor.attack(), "block")["timing"]
    whole_attack_ms = (time.perf_counter_ns() - started) / 1e6
    assert timing["clock"] == "perf_counter_ns"
    assert 0 < timing["enforced_ms"] < timing["confirmed_ms"] < whole_attack_ms
    # Readings of the clock itself mean nothing outside this process and are not kept.
    assert set(timing) == {
        "clock", "token_event", "token_used_at", "enforced_at", "confirmed_at", "enforced_ms", "confirmed_ms"
    }


def test_the_history_keeps_utc_times_beside_the_measurement(visitor):
    body = visitor.attack()
    timing = newest(body, "block")["timing"]
    token_event = visitor.get(f"/api/events/{timing['token_event']}").json()
    assert (token_event["path"], token_event["ts"]) == ("/unlock", timing["token_used_at"])
    used, enforced, confirmed = (
        datetime.fromisoformat(timing[k]) for k in ("token_used_at", "enforced_at", "confirmed_at")
    )
    assert used < enforced < confirmed


def test_an_unknown_decision_stops_the_request():
    home = Home(random.Random(1))
    home.gateway.policy = lambda _p: "alow"
    with pytest.raises(ValueError):
        home.link("owner_phone").ping(home.ip("camera"))


# Verification


@pytest.mark.parametrize(("steps", "expected"), [(STEPS[:2], "diverted"), (STEPS, "blocked")])
def test_every_action_is_checked_with_a_recorded_request(visitor, steps, expected):
    action = visitor.attack(*steps)["actions"][0]
    check = action["checks"][-1]
    assert (check["expected"], check["actual"], check["passed"]) == (expected, expected, True)
    event = visitor.get(f"/api/events/{check['event']}").json()
    assert (event["origin"], event["method"], event["path"]) == ("verifier", "GET", "/info")
    assert (event["src_ip"], event["dst_ip"], event["ts"]) == (
        check["source_ip"], check["destination_ip"], check["ts"],
    )


def test_a_failed_check_is_never_shown_as_success(visitor):
    # Break the enforcement on purpose: the rule is set but nothing obeys it.
    visitor.lab.home.gateway.policy = lambda _p: "allow"
    body = visitor.attack()
    block = newest(body, "block")
    assert block["status"] == "unconfirmed"
    assert (block["checks"][-1]["actual"], block["timing"]) == ("delivered", None)
    assert "active" not in steps_of(body, block)


def test_test_requests_are_not_evidence(visitor):
    body = visitor.attack()
    tests = {e["seq"] for e in body["events"] if e["origin"] == "verifier"}
    assert tests
    cited = {s for i in body["incidents"] for p in (*i["inputs"], *i["timeline"]) for s in p["events"]}
    assert not tests & cited


# Household devices


def test_infected_owner_phone_waits_for_the_owner(visitor):
    body = visitor.scenario("phone")
    (action,) = body["actions"]
    assert (action["kind"], action["status"], action["household"]) == ("block", "pending_approval", True)
    assert (action["enforced_at"], action["expires_at"], action["checks"]) == (None, None, [])
    assert visitor.defence.policy_state() == {}
    assert send(visitor, "owner_phone", "hub", Request("GET", "/info"), 443, True).answered
    assert len(visitor.scenario("phone")["actions"]) == 1  # one question, not two


def test_approve_blocks_the_phone_and_checks_it(visitor):
    (action,) = visitor.scenario("phone")["actions"]
    body = visitor.decide(action, "approve")
    (action,) = body["actions"]
    assert (action["status"], action["approved"], action["checks"][-1]["passed"]) == ("active", True, True)
    assert steps_of(body, action) == ["pending_approval", "unconfirmed", "active"]
    assert "owner" in {e["actor"] for e in body["audit"]}
    assert not send(visitor, "owner_phone", "hub", Request("GET", "/info"), 443, True).answered


def test_reject_changes_nothing_until_new_evidence(visitor):
    (action,) = visitor.scenario("phone")["actions"]
    body = visitor.decide(action, "reject")
    assert body["actions"][0]["status"] == "rejected"
    assert visitor.defence.policy_state() == {}
    visitor.lab.home.run_next_routine()
    assert len(visitor.state()["actions"]) == 1
    assert [a["status"] for a in visitor.scenario("phone")["actions"]] == ["pending_approval", "rejected"]


def test_household_devices_are_never_acted_on_whatever_the_score(visitor):
    home = visitor.lab.home
    for key in ("owner_phone", "hub", "speaker"):
        link = home.link(key)
        for ip in range(2, 40):
            link.ping(f"10.20.0.{ip}")
        for name, password in DEFAULT_LOGINS * 3:
            link.request(home.ip("lock"), 443, Request("POST", "/login", name, password), tls=True)
        reply = link.request(home.ip("decoy_camera"), 80, Request("GET", BAIT, *CAMERA_LOGIN), tls=False)
        value = TOKEN.search(reply.response.body["text"]).group()
        link.request(home.ip("lock"), 443, Request("POST", "/unlock", token=value), tls=True)
    visitor.scenario("outbound")
    body = visitor.state()
    assert visitor.defence.policy_state() == {}
    waiting = [a for a in body["actions"] if a["status"] == "pending_approval"]
    assert {a["source_ip"] for a in waiting} == {home.ip(k) for k in ("owner_phone", "hub", "speaker")}


def test_a_scan_while_blocked_does_not_break_the_story(visitor):
    block = newest(visitor.attack(), "block")
    body = visitor.attack("scan")
    assert body["attacker"]["log"][-1]["lines"][0]["text"] == "Nothing answered."
    visitor.decide(block, "undo")
    again = newest(visitor.attack("token"), "block")
    assert (again["status"], again["id"] != block["id"]) == ("active", True)


def test_undoing_a_diversion_withdraws_the_block_request_beside_it(visitor):
    home = visitor.lab.home
    link = home.link("owner_phone")
    for ip in range(2, 40):
        link.ping(f"10.20.0.{ip}")
    for name, password in DEFAULT_LOGINS * 3:
        link.request(home.ip("lock"), 443, Request("POST", "/login", name, password), tls=True)
    reply = link.request(home.ip("decoy_camera"), 80, Request("GET", BAIT, *CAMERA_LOGIN), tls=False)
    visitor.plug("speaker", True)
    divert = newest(visitor.state(), "divert")
    visitor.decide(divert, "approve")
    value = TOKEN.search(reply.response.body["text"]).group()
    link.request(home.ip("lock"), 443, Request("POST", "/unlock", token=value), tls=True)
    visitor.plug("speaker", True)
    block = newest(visitor.state(), "block")
    assert block["status"] == "pending_approval"
    body = visitor.decide(divert, "undo")
    assert newest(body, "block")["status"] == "replaced"
    visitor.decide(block, "approve", expect=409)
    assert visitor.defence.policy_state() == {}


def test_a_household_name_does_not_make_a_household_device(visitor):
    home = visitor.lab.home
    object.__setattr__(home.hosts["attacker"], "hostname", "owner-phone")
    assert newest(visitor.attack(), "block")["household"] is False


def test_the_guest_is_never_blocked(visitor):
    visitor.attack()
    for _ in range(20):
        body = visitor.scenario("guest")
    guest = visitor.lab.home.ip("guest_phone")
    assert guest not in visitor.defence.policy_state()
    assert guest not in {a["source_ip"] for a in body["actions"]}
    assert {e["decision"] for e in sent_by(body, guest)} == {"allow"}


# Undo and expiry


def test_undo_restores_the_exact_state_before(visitor):
    visitor.attack("scan", "password", "files")
    before = visitor.defence.policy_state()
    block = newest(visitor.attack("token"), "block")
    audit_before = visitor.get("/api/audit").json()["entries"]

    body = visitor.decide(block, "undo")
    assert visitor.defence.policy_state() == before
    assert newest(body, "divert")["status"] == "active"
    assert newest(body, "block")["status"] == "undone"
    assert steps_of(body, block)[-2:] == ["undone", "release confirmed"]
    audit_after = visitor.get("/api/audit").json()["entries"]
    assert audit_after[-len(audit_before):] == audit_before

    body = visitor.decide(newest(body, "divert"), "undo")
    assert visitor.defence.policy_state() == {}
    check = newest(body, "divert")["checks"][-1]
    assert (check["actual"], check["destination_ip"]) == ("delivered", visitor.lab.home.ip("camera"))


def test_old_evidence_does_not_block_again_but_new_evidence_does(visitor):
    body = visitor.attack()
    for kind in ("block", "divert"):
        body = visitor.decide(newest(body, kind), "undo")
    # The same device is active again, and its incident still scores 80.
    visitor.lab.home.link("attacker").ping(visitor.lab.home.ip("camera"))
    visitor.attack("scan")
    assert visitor.defence.policy_state() == {}
    assert visitor.state()["incidents"][0]["score"] == 80
    visitor.attack("token")
    assert [k for k, _ in visitor.defence.policy_state().values()] == ["block"]


def test_a_block_ends_after_fifteen_minutes(visitor, monkeypatch):
    now = visitor.app.state.labs._clock()
    clock = {"now": now}
    monkeypatch.setattr(visitor.defence, "_clock", lambda: clock["now"])
    block = newest(visitor.attack(), "block")
    clock["now"] = now + BLOCK_SECONDS - 5
    assert newest(visitor.state(), "block")["status"] == "active"
    clock["now"] = now + BLOCK_SECONDS + 5
    body = visitor.state()
    ended = newest(body, "block")
    assert (ended["id"], ended["status"], ended["checks"][-1]["actual"]) == (block["id"], "expired", "delivered")
    assert steps_of(body, block)[-2:] == ["expired", "release confirmed"]
    assert [k for k, _ in visitor.defence.policy_state().values()] == ["divert"]
    assert len(visitor.state()["actions"]) == 2
    visitor.decide(block, "undo", expect=409)


def test_expiry_also_works_when_the_next_request_arrives_first(visitor, monkeypatch):
    now = visitor.app.state.labs._clock()
    clock = {"now": now}
    monkeypatch.setattr(visitor.defence, "_clock", lambda: clock["now"])
    visitor.attack()
    clock["now"] = now + BLOCK_SECONDS
    reply = send(visitor, "attacker", "lock", Request("GET", "/info"), 443, True)
    assert reply.answered


# Duplicates, order, races and separation


def test_repeating_a_decision_changes_nothing(visitor):
    (action,) = visitor.scenario("phone")["actions"]
    for decision in ("approve", "undo"):
        first = visitor.decide(action, decision)
        second = visitor.decide(action, decision)
        assert (first["actions"], first["audit"]) == (second["actions"], second["audit"])
    # An old Approve click after the undo must not block the phone again.
    visitor.decide(action, "approve")
    assert visitor.defence.policy_state() == {}


@pytest.mark.parametrize(("first", "then"), [("approve", "reject"), ("reject", "approve"), ("reject", "undo")])
def test_decisions_in_an_impossible_order_are_refused(visitor, first, then):
    (action,) = visitor.scenario("phone")["actions"]
    visitor.decide(action, first)
    before = visitor.defence.policy_state()
    visitor.decide(action, then, expect=409)
    assert visitor.defence.policy_state() == before


def test_many_clicks_at_the_same_moment_act_once(visitor):
    (action,) = visitor.scenario("phone")["actions"]
    with ThreadPoolExecutor(8) as pool:
        codes = list(pool.map(
            lambda d: visitor.post(f"/api/actions/{action['id']}/{d}").status_code,
            ["approve", "reject"] * 8,
        ))
    assert set(codes) <= {200, 409}
    entries = visitor.get("/api/audit").json()["entries"]
    decided = [e for e in entries if e["actor"] == "owner"]
    assert len(decided) == 1


def test_simultaneous_attacks_make_one_block(visitor):
    visitor.attack("scan", "password", "files")
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda _: visitor.attack("token"), range(16)))
    assert [a["kind"] for a in visitor.state()["actions"]] == ["block", "divert"]


def test_reset_while_an_approval_waits(visitor):
    (action,) = visitor.scenario("phone")["actions"]
    old_world = visitor.lab.world
    body = visitor.post("/api/session/reset").json()
    assert (body["actions"], body["audit"], body["investigations"]) == ([], [], [])
    visitor.decide(action, "approve", expect=404)
    assert visitor.defence.policy_state() == old_world.defence.policy_state() == {}


def test_a_reset_lab_defends_itself_again(visitor):
    visitor.attack()
    visitor.post("/api/session/reset")
    assert send(visitor, "owner_phone", "camera", Request("GET", "/info")).answered
    body = visitor.attack()
    assert newest(body, "block")["status"] == "active"
    assert body["audit"][-1]["number"] == 1


def test_labs_cannot_see_or_decide_each_others_actions(make_api):
    app, api = make_api()
    mine, other = Visitor(app, api), Visitor(app, api)
    (action,) = mine.scenario("phone")["actions"]
    for decision in ("approve", "reject", "undo"):
        other.decide(action, decision, expect=404)
        assert api.post(f"/api/actions/{action['id']}/{decision}").status_code == 401
    assert (other.state()["actions"], other.get("/api/audit").json()["entries"]) == ([], [])
    assert mine.state()["actions"][0]["status"] == "pending_approval"
    mine.attack()
    assert other.defence.policy_state() == {}


def test_action_routes_check_their_input(visitor):
    assert visitor.post("/api/actions/../approve").status_code == 404
    assert visitor.post("/api/actions/ABC/approve").status_code == 422
    assert visitor.post(f"/api/actions/{'0' * 16}/delete").status_code == 422
    assert visitor.post(f"/api/actions/{'0' * 16}/approve").status_code == 404
    assert visitor.api.get("/api/audit").status_code == 401


def test_decisions_are_rate_limited(make_api):
    visitor = Visitor(*make_api(actions_per_minute_per_lab=2))
    codes = [visitor.post(f"/api/actions/{'0' * 16}/undo").status_code for _ in range(3)]
    assert codes == [404, 404, 429]


# Records


def test_audit_entries_are_numbered_timed_and_point_at_real_events(visitor):
    body = visitor.attack()
    visitor.decide(newest(body, "block"), "undo")
    entries = visitor.get("/api/audit").json()["entries"][::-1]
    assert [e["number"] for e in entries] == list(range(1, len(entries) + 1))
    times = [datetime.fromisoformat(e["ts"]) for e in entries]
    assert times == sorted(times)
    assert all(t.utcoffset() == timedelta(0) for t in times)
    for seq in {s for e in entries for s in e["events"]}:
        assert visitor.get(f"/api/events/{seq}").status_code == 200


def test_the_state_machine_has_no_way_back_from_an_ended_action():
    assert all(TRANSITIONS[s] == set() for s in ("rejected", "undone", "expired"))
    assert "active" not in TRANSITIONS["new"] | TRANSITIONS["pending_approval"]


@pytest.mark.parametrize("bad", ["unblock", "delete", "", "BLOCK"])
def test_policy_refuses_unknown_recommendations(visitor, bad):
    assert bad not in RECOMMENDATIONS
    verdict = visitor.defence.review(visitor.lab.home.ip("attacker"), bad)
    assert verdict["accepted"] is False


def test_divert_type_carries_only_an_address():
    assert Divert("10.20.0.9").to == "10.20.0.9"
