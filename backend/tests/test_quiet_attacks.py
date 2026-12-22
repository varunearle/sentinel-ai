"""Signals for attacks that are slow, shared between devices, or avoid the decoy.

The limits are tested right below and right at the point where they apply.
"""

from dataclasses import replace

import pytest
from test_trap import make_event, points

from sentinel.deception import BAIT_PATH, DECOY_LOGIN, Honeytokens
from sentinel.detection import RULES, TOKEN_MINIMUM_SCORE, Detector, Expectations, response_level
from sentinel.network import Request

NONE = frozenset()
NEW = ("slow_scan", "shared_scan", "slow_guessing", "shared_guessing", "repeated_outbound", "stored_files")
ME, LOCK, DECOY = "10.20.0.9", "10.20.0.5", "10.20.0.7"


def reports(events, household=NONE, pairs=NONE):
    detector = Detector(Expectations(pairs, NONE, NONE, frozenset({DECOY}), household), Honeytokens())
    for number, event in enumerate(events, 1):
        detector.observe(replace(event, seq=number))
    detector.update()
    return {ip: r for r in detector.reports() for ip in r["sources"]}


def rules(events, ip=ME, **options):
    found = reports(events, **options)
    return set(points(found[ip])) if ip in found else set()


def at(second, **changes):
    """make_event only counts seconds within its own range, so time is set here."""
    event = make_event(1, 0, **changes)
    minutes, seconds = divmod(int(second), 60)
    hours, minutes = divmod(minutes, 60)
    return replace(event, ts=f"2026-01-05T{10 + hours:02}:{minutes:02}:{seconds:02}.000000+00:00")


def ping(second, target, **changes):
    return at(second, protocol="ping", dst_ip=f"10.20.0.{target}", auth="none", path=None, **changes)


@pytest.mark.parametrize(
    ("addresses", "gap", "expected"),
    [
        (20, 60, {"slow_scan"}),
        (19, 60, set()),
        (20, 13, {"slow_scan"}),  # 5 separate minutes
        (20, 12, set()),  # 4 separate minutes
        (20, 200, set()),  # more than an hour
        (20, 1, {"scanning"}),  # quick, so the old rule
    ],
)
def test_slow_scan(addresses, gap, expected):
    assert rules([ping(n * gap, n + 10) for n in range(addresses)]) == expected


def test_asking_the_same_few_devices_again_is_no_scan():
    assert rules([ping(n * 60, 10 + n % 5) for n in range(55)]) == set()


@pytest.mark.parametrize(
    ("logins", "gap", "expected"),
    [(8, 60, {"slow_guessing"}), (7, 60, {"unexpected"}), (8, 600, {"unexpected"}), (8, 1, {"failed_logins"})],
)
def test_slow_guessing(logins, gap, expected):
    assert rules([at(n * gap) for n in range(logins)]) == expected


def test_a_phone_with_an_old_password_for_its_own_device_is_not_guessing():
    assert rules([at(n * 60) for n in range(30)], pairs=frozenset({(ME, LOCK)})) == set()


@pytest.mark.parametrize(("devices", "expected"), [(2, {"unexpected"}), (3, {"failed_logins"})])
def test_one_try_on_several_devices(devices, expected):
    assert rules([at(n * 600, dst_ip=f"10.20.0.{n + 20}") for n in range(devices)]) == expected


def shared_scan(sources, each):
    return [
        ping(n * 20 + s, 10 + n * len(sources) + s, src_ip=ip)
        for n in range(each)
        for s, ip in enumerate(sources)
    ]


def test_unknown_devices_that_share_a_scan_are_all_noticed():
    team = ["10.20.0.40", "10.20.0.41", "10.20.0.42", "10.20.0.43"]
    found = reports(shared_scan(team, 5))
    assert {ip: set(points(found[ip])) for ip in team} == {ip: {"shared_scan"} for ip in team}
    assert reports(shared_scan(team, 4)) == {}


def test_household_devices_and_bystanders_are_no_part_of_a_team():
    team = ["10.20.0.40", "10.20.0.41", "10.20.0.42", "10.20.0.43"]
    assert reports(shared_scan(team, 5), household=frozenset(team)) == {}
    bystander = "10.20.0.50"
    found = reports([*shared_scan(team, 5), ping(101, 10, src_ip=bystander), ping(102, 11, src_ip=bystander)])
    assert bystander not in found


@pytest.mark.parametrize(("each", "expected"), [(4, "shared_guessing"), (3, "unexpected")])
def test_shared_guessing(each, expected):
    team = ["10.20.0.40", "10.20.0.41"]
    events = [at(n * 40 + s, src_ip=ip) for n in range(each) for s, ip in enumerate(team)]
    assert all(rules(events, ip) == {expected} for ip in team)


def test_a_guest_beside_a_busy_attacker_is_not_treated_as_a_partner(visitor):
    """Found in the security review: this guest was diverted for what the attacker did."""
    stage = visitor.lab.world
    home = stage.home
    home.set_connected("attacker", True)
    attacker = home.link("attacker")
    for n in range(2, 24):
        attacker.ping(f"10.20.0.{n}")
    for n in range(12):
        attacker.request(home.ip("speaker"), 8443, Request("POST", "/login", "owner", str(n)), tls=True)
    home.run_guest_visit()
    guest = home.link("guest_phone")
    for n in range(40, 46):
        guest.ping(f"10.20.0.{n}")
    guest.request(home.ip("speaker"), 8443, Request("POST", "/login", "owner", "typo"), tls=True)
    stage.detector.update()
    scores = [r["score"] for r in stage.detector.reports() if guest.ip in r["sources"]]
    assert scores == [10]
    assert not [a for a in stage.defence._actions.values() if a.source_ip == guest.ip]


@pytest.mark.parametrize(
    ("contacts", "gap", "expected"),
    [(5, 60, {"repeated_outbound"}), (4, 60, {"outbound"}), (30, 1, {"outbound"})],
)
def test_repeated_outbound(contacts, gap, expected):
    events = [at(n * gap, dst_ip="203.0.113.50", path="/collect", auth="none") for n in range(contacts)]
    assert rules(events) == expected


def test_each_server_is_judged_on_its_own():
    events = [at(n * 60, dst_ip=f"203.0.113.{n}", path="/collect", auth="none") for n in range(9)]
    assert rules(events) == {"outbound"}


def open_file(second, **changes):
    return at(second, method="GET", path="/files", auth="accepted", status=200, **changes)


def test_stored_files_count_only_when_they_were_really_read_and_the_decoy_was_avoided():
    assert rules([open_file(0)]) == {"stored_files"}
    assert rules([open_file(0, decision="divert", diverted_to=DECOY)]) == {"unexpected"}
    assert rules([replace(open_file(0), auth="rejected", status=401)]) == {"unexpected"}
    assert rules([open_file(0), open_file(1, dst_ip=DECOY)]) == {"decoy_contact", "unexpected"}


def test_no_new_signal_can_block_anyone_on_its_own():
    weights = {r.id: r.weight for r in RULES}
    assert set(NEW) <= set(weights)
    assert all(response_level(weights[rule]) in ("monitor", "alert") for rule in NEW)
    # Nor can one push the loudest attack without a fake key over the line.
    loud = {"decoy_contact": 25, "scanning": 15, "failed_logins": 15, "unexpected": 10}
    assert sum(loud.values()) - 15 + 25 < TOKEN_MINIMUM_SCORE


def test_no_event_supports_two_signals():
    events = [ping(n * 5, n + 10) for n in range(25)] + [ping(200 + n * 60, n + 40) for n in range(20)]
    events += [at(2000 + n * 30) for n in range(12)]
    events += [at(2500 + n * 60, dst_ip="203.0.113.50", path="/x", auth="none") for n in range(6)]
    report = reports(events)[ME]
    cited = [seq for i in report["inputs"] for seq in i["events"]]
    assert len(cited) == len(set(cited))
    assert {"slow_scan", "slow_guessing", "repeated_outbound"} == set(points(report))
    assert sum(i["event_count"] for i in report["inputs"]) == len(events)


def test_a_household_device_still_only_gets_a_request(visitor):
    """The strongest new evidence against a registered phone changes nothing without the owner."""
    home = visitor.lab.world.home
    phone = home.link("owner_phone")
    for n in range(2, 63):
        phone.ping(f"10.20.0.{n}")
    for word in range(6):
        phone.request(home.ip("decoy_camera"), 80, Request("POST", "/login", "x", str(word)), tls=False)
    phone.request(home.ip("decoy_camera"), 80, Request("GET", BAIT_PATH, *DECOY_LOGIN), tls=False)
    phone.request("203.0.113.50", 443, Request("GET", "/collect"), tls=True)
    actions = visitor.defence._actions.values()
    assert [a.status for a in actions] == ["pending_approval"]
    assert all(a.enforced_at is None for a in actions)
