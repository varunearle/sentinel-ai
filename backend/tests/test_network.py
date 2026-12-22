"""The gateway is the only way between devices, and records what passes."""

import random

from sentinel.home import CAMERA_LOGIN, Home
from sentinel.network import Host, Request


def make_home() -> Home:
    return Home(random.Random(7))


def address_of(home: Home, key: str) -> str:
    return home._links[key].ip


def test_each_request_is_recorded_once_with_its_real_source():
    home = make_home()
    phone, camera = home._links["owner_phone"], address_of(home, "camera")
    reply = phone.request(camera, 80, Request("GET", "/snapshot", *CAMERA_LOGIN), tls=False)
    events = home.gateway.drain_events()
    assert reply.response.status == 200
    assert [e.seq for e in events] == [reply.seq]
    assert (events[0].src_ip, events[0].dst_ip) == (phone.ip, camera)
    assert events[0].auth == "accepted"
    assert events[0].source_type == "controlled_simulation"


def test_hosts_hold_no_route_to_each_other():
    assert set(Host.__dataclass_fields__) == {"key", "label", "mac", "hostname", "services"}


def test_passwords_are_never_recorded():
    home = make_home()
    home._links["owner_phone"].request(
        address_of(home, "lock"), 443, Request("POST", "/login", "owner", "secret-guess"), tls=True
    )
    event = home.gateway.drain_events()[0]
    assert event.auth == "rejected"
    assert "secret-guess" not in repr(event)
    assert "secret-guess" not in repr(Request("GET", "/", "a", "secret-guess"))


def test_unplugged_device_neither_answers_nor_sends():
    home = make_home()
    home.set_connected("camera", False)
    phone, camera = home._links["owner_phone"], home._links["camera"]
    assert phone.ping(camera.ip).outcome == "timeout"
    assert camera.ping(phone.ip).outcome == "timeout"


def test_reconnected_device_keeps_its_address():
    home = make_home()
    before = address_of(home, "bulb")
    home.set_connected("bulb", False)
    home.set_connected("bulb", True)
    assert address_of(home, "bulb") == before


def test_normal_routines_all_succeed_in_a_full_home():
    home = make_home()
    for _ in range(6):
        home.run_next_routine()
    events = home.gateway.drain_events()
    assert len(events) == 6
    assert all(e.status == 200 and e.origin == "home" for e in events)
