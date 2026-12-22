"""Discovery and vulnerability checks work from answers, not from a device list."""

import ast
import random
from pathlib import Path

import pytest

import sentinel
from sentinel.checks import FOUND, NOT_APPLICABLE, PASSED, _version, check_device
from sentinel.discovery import Clue, discover, judge
from sentinel.home import Home, device_handler
from sentinel.network import Gateway, Host, Service


def scan(home: Home) -> dict:
    gateway = home.gateway
    link = gateway.scanner_link()
    found = discover(link, gateway.lease_hostname)
    names = {"guest-phone": "guest", "labcam-2": "decoy"}
    return {names.get(d.hostname, d.type): (d, check_device(link, d)) for d in found}


def results(checks) -> dict[str, str]:
    return {c.rule.id: c.result for c in checks}


@pytest.mark.parametrize("module", ["discovery.py", "checks.py", "attacker.py"])
def test_scanner_code_cannot_see_the_device_definitions(module):
    tree = ast.parse((Path(sentinel.__file__).parent / module).read_text())
    imported = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    imported |= {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    assert not any(bad in (name or "") for name in imported for bad in ("home", "deception"))


def test_finds_every_connected_device():
    found = scan(Home(random.Random(1)))
    assert set(found) == {"hub", "camera", "decoy", "lock", "bulb", "speaker", "phone"}


@pytest.mark.parametrize("seed", range(20))
def test_finds_devices_wherever_their_addresses_are(seed):
    home = Home(random.Random(seed))
    for kind in ("camera", "lock"):
        assert scan(home)[kind][0].ip == home._links[kind].ip


def test_unplugged_device_is_not_found_and_guest_is_when_it_joins():
    home = Home(random.Random(2))
    home.set_connected("bulb", False)
    home.set_connected("guest_phone", True)
    found = scan(home)
    assert "bulb" not in found
    assert "guest" in found


def test_confidence_depends_on_how_many_clues_agree():
    found = scan(Home(random.Random(3)))
    assert found["camera"][0].confidence == "high"
    assert found["phone"][0].confidence == "low"  # only a hostname to go on


def test_contradicting_clues_are_not_guessed():
    clues = [Clue("server", "camera", "", (1,)), Clue("hostname", "lock", "", (2,))]
    assert judge(clues) == ("unknown", "low")
    assert judge([]) == ("unknown", "none")


def test_check_results_for_every_device():
    found = scan(Home(random.Random(4)))
    names = ("default_password", "missing_login", "plain_text", "old_firmware")
    actual = {kind: tuple(results(checks)[n] for n in names) for kind, (_, checks) in found.items()}
    assert actual == {
        "camera": (FOUND, PASSED, FOUND, FOUND),
        "decoy": (FOUND, PASSED, FOUND, FOUND),  # the same as the camera it copies
        "bulb": (NOT_APPLICABLE, FOUND, FOUND, PASSED),
        "speaker": (PASSED, PASSED, PASSED, FOUND),
        "lock": (PASSED, PASSED, PASSED, PASSED),
        "hub": (PASSED, PASSED, PASSED, PASSED),
        "phone": (NOT_APPLICABLE,) * 4,
    }


def test_findings_follow_the_device_and_not_its_name():
    """The same camera with a changed password and TLS must come back clean."""
    gateway = Gateway(random.Random(5))
    fixed = device_handler(
        "LabCam-httpd",
        {"type": "camera", "model": "LabCam C1", "firmware": "1.4.1"},
        {"/snapshot": {}},
        ("owner", "a-long-unique-password"),
    )
    gateway.connect_host(Host("x", "x", "02:00:00:00:00:01", "labcam", (Service(443, True, fixed),)))
    link = gateway.scanner_link()
    (device,) = discover(link, gateway.lease_hostname)
    assert set(results(check_device(link, device)).values()) == {PASSED}


def test_evidence_points_at_events_about_that_device():
    home = Home(random.Random(6))
    found = scan(home)
    events = {e.seq: e for e in home.gateway.drain_events()}
    for device, checks in found.values():
        for check in checks:
            assert check.result == NOT_APPLICABLE or check.events
            assert all(events[seq].dst_ip == device.ip for seq in check.events)
    password = next(c for c in found["camera"][1] if c.rule.id == "default_password")
    assert events[password.events[0]].auth == "accepted"


def test_hostile_device_answers_are_contained():
    gateway = Gateway(random.Random(8))
    hostile = device_handler(
        "x" * 5000, {"type": ["camera"], "model": "A" * 5000, "firmware": "9\n<script>"}, {}, None
    )
    gateway.connect_host(Host("x", "x", "02:00:00:00:00:02", "\x00\x1b", (Service(80, False, hostile),)))
    link = gateway.scanner_link()
    (device,) = discover(link, gateway.lease_hostname)
    assert device.type == "unknown"
    assert len(device.model) == 60
    assert results(check_device(link, device))["old_firmware"] == NOT_APPLICABLE


def test_versions_compare_as_numbers():
    assert _version("1.10.0") > _version("1.9.9")
    assert _version("1.2") == _version("1.2.0")
    assert _version("latest") is None
