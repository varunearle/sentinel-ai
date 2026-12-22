"""Every report must agree with the gateway about who was asked and who answered.

Addresses are random, so the attacker meets the real camera before or after the
diversion. Each test runs several labs to see both orders.
"""

import re

import pytest
from conftest import STEPS

from sentinel.network import Request

CLAIMS_REAL_ANSWER = re.compile(r"(?i)\b(login accepted|requested /|opened /|accepted a login)")


def events_of(visitor):
    body = visitor.state()
    first = body["events"][0]["seq"]
    older = [visitor.get(f"/api/events/{n}").json() for n in range(1, first)]
    return body, {e["seq"]: e for e in [*older, *body["events"]]}


def answered_by(event):
    return (event["diverted_to"] or event["dst_ip"]) if event["outcome"] == "answered" else None


def check_everything(visitor):
    """Compare each representation the page shows with the stored events."""
    body, events = events_of(visitor)
    home = {h["key"]: h["ip"] for h in body["home"]}
    camera, decoy = home["camera"], home["decoy_camera"]

    for incident in body["incidents"]:
        for entry in incident["timeline"]:
            cited = [events[s] for s in entry["events"]]
            if entry["rule"] == "scanning":
                assert ("blocked" in entry["text"]) == any(e["decision"] == "block" for e in cited)
                continue
            for event in cited:
                assert entry["dst_ip"] == event["dst_ip"]
                assert entry["decision"] == event["decision"]
                assert entry["answered_by"] == answered_by(event)
            if entry["decision"] == "divert":
                assert "diverted to the decoy camera" in entry["text"]
            if entry["decision"] == "block":
                assert "blocked at the gateway" in entry["text"]
            if entry["decision"] != "allow":
                assert not CLAIMS_REAL_ANSWER.search(entry["text"]), entry["text"]
                assert entry["answered_by"] != camera

    for report in body["investigations"]:
        for claim in report["timeline"]:
            decisions = {events[s]["decision"] for s in claim["events"]}
            if decisions == {"divert"}:
                assert "diverted to the decoy camera" in claim["text"]
                assert not CLAIMS_REAL_ANSWER.search(claim["text"])
        for device in report["affected_devices"]:
            cited = [events[s] for s in device["events"]]
            if device["ip"] == camera:
                reached = [e for e in events.values() if e["dst_ip"] == camera and e["origin"] == "home"
                           and e["src_ip"] in incident["sources"] and e["decision"] == "allow"
                           and e["auth"] == "accepted"]
                assert ("Accepted a login" in device["text"]) == bool(reached)
                assert ("diverted" in device["text"]) == any(e["decision"] == "divert" for e in cited)
            if device["ip"] == decoy and "in place of the real camera" in device["text"]:
                assert any(e["diverted_to"] == decoy for e in cited)

    for step in body["attacker"]["log"]:
        for line in step["lines"]:
            if line["event"] is not None:
                assert line["diverted_to"] == events[line["event"]]["diverted_to"]

    for token in body["honeytokens"]:
        assert answered_by(events[token["event"]]) == decoy

    for entry in body["audit"]:
        if entry["actor"] == "verifier" and "got diverted" in entry["text"]:
            (seq,) = entry["events"]
            assert events[seq]["diverted_to"] == decoy
            assert "The decoy camera answered it, not the real camera." in entry["text"]
    return body, events


@pytest.mark.parametrize("lab", range(6))
def test_every_view_agrees_with_the_gateway_at_every_step(visitor, lab):
    for step in STEPS:
        visitor.attack(step)
        check_everything(visitor)
    visitor.attack("scan", "password", "files", "token")  # everything is blocked now
    check_everything(visitor)


def test_after_the_diversion_no_attacker_login_reaches_the_real_camera(visitor):
    visitor.attack()
    body, events = check_everything(visitor)
    camera = next(h["ip"] for h in body["home"] if h["key"] == "camera")
    diverted = [e for e in events.values() if e["decision"] == "divert" and e["origin"] == "home"]
    assert diverted
    first = min(e["seq"] for e in diverted)
    later = [e for e in events.values() if e["seq"] >= first and e["dst_ip"] == camera
             and e["origin"] == "home" and e["src_ip"] == diverted[0]["src_ip"]]
    assert all(e["decision"] != "allow" for e in later)


def test_a_diverted_and_a_direct_request_never_share_an_entry(visitor):
    """The same login, sent before and after the diversion, stays two entries."""
    home = visitor.lab.home
    link, camera = home.link("attacker"), home.ip("camera")
    visitor.attack("scan")
    login = Request("POST", "/login", "admin", "admin")
    link.request(camera, 80, login, tls=False)
    link.request(home.ip("decoy_camera"), 80, login, tls=False)  # score 50: diverted from here on
    link.request(camera, 80, login, tls=False)
    visitor.app.state.labs._save_events(visitor.lab)
    body, _ = check_everything(visitor)
    entries = [t for t in body["incidents"][0]["timeline"] if t["dst_ip"] == camera]
    assert [(t["text"], t["decision"]) for t in entries] == [
        ("Login accepted", "allow"),
        ("Login attempt, diverted to the decoy camera, which accepted it", "divert"),
    ]
    device = next(d for d in body["investigations"][0]["affected_devices"] if d["ip"] == camera)
    assert device["text"] == "Accepted a login from the source. The gateway diverted 1 request to the decoy instead."


def test_a_missing_decoy_is_never_said_to_have_answered(visitor):
    visitor.attack("scan", "password")
    visitor.plug("decoy_camera", False)
    home = visitor.lab.home
    request = Request("GET", "/files", "admin", "admin")
    home.link("attacker").request(home.ip("camera"), 80, request, tls=False)
    visitor.app.state.labs._save_events(visitor.lab)
    body, _ = events_of(visitor)
    entry = body["incidents"][0]["timeline"][-1]  # it never arrived, so it counts as a probe
    assert (entry["rule"], entry["decision"], entry["answered_by"]) == ("scanning", "divert", None)
    assert entry["text"] == "Probed 1 address, 1 probe diverted to the decoy camera"
