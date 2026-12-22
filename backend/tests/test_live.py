"""Real sockets into the gateway. Everything here stays on this computer."""

import socket
import time

import pytest
from fastapi.testclient import TestClient

from sentinel.live import live_settings, private_address
from sentinel.main import create_app
from sentinel.network import Request

GET = b"GET / HTTP/1.1\r\nHost: x\r\n%s\r\n"


def free_base() -> int:
    """62 neighbouring free ports, away from the ones the product uses."""
    for base in range(21000, 60000, 100):
        try:
            for port in range(base + 2, base + 64):
                with socket.socket() as s:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    s.bind(("127.0.0.1", port))
            return base
        except OSError:
            continue
    raise RuntimeError("no free ports")


class Live:
    def __init__(self, tmp_path, **changes) -> None:
        self.base = free_base()
        self.app = create_app(
            live_settings(
                "127.0.0.1", str(tmp_path / "live.db"),
                **{"live_port_base": self.base, "live_seconds_per_request": 0.6, **changes},
            )
        )
        self.api = TestClient(self.app, base_url="http://localhost")

    def open(self):
        self.api.__enter__()
        # Never open the real camera during tests; capture is covered with a fake one.
        self.app.state.live._webcam._capturers = []
        self.token = self.api.post("/api/session").json()["token"]
        self.headers = {"Authorization": f"Bearer {self.token}"}
        return self

    @property
    def lab(self):
        return self.app.state.live.session()[1]

    def port(self, key: str) -> int:
        return self.base + int(self.lab.home.ip(key).rpartition(".")[2])

    def send(self, key: str, data: bytes = GET % b"") -> bytes:
        with socket.create_connection(("127.0.0.1", self.port(key)), timeout=5) as s:
            s.sendall(data)
            return read_all(s)

    def state(self):
        return self.api.get("/api/state", headers=self.headers).json()

    def real_events(self):
        return [e for e in self.state()["events"] if e["source_type"] == "live_lan"]


def read_all(s: socket.socket) -> bytes:
    got = b""
    try:
        while part := s.recv(4096):
            got += part
    except ConnectionResetError:
        pass
    return got


@pytest.fixture
def make_live(tmp_path):
    made = []

    def make(**changes):
        made.append(Live(tmp_path, **changes).open())
        return made[-1]

    yield make
    for live in made:
        live.api.__exit__(None, None, None)


@pytest.fixture
def live(make_live):
    return make_live()


def test_a_real_request_is_answered_and_recorded_with_its_real_address(live):
    answer = live.send("bulb", GET % b"Accept: text/html\r\n")
    assert answer.startswith(b"HTTP/1.1 200")
    assert b"LabBulb B1" in answer  # a non-camera device shows its plain page
    [event] = live.real_events()
    state = live.state()
    sender = next(d for d in state["home"] if d["ip"] == event["src_ip"])
    assert (sender["label"], sender["real_ip"]) == ("Unknown device 1", "127.0.0.1")
    assert (event["dst_ip"], event["path"]) == (live.lab.home.ip("bulb"), "/")
    assert state["live"]["address"] == f"http://127.0.0.1:{live.port('camera')}"


def test_a_header_cannot_change_who_sent_it(live):
    live.send("camera", GET % b"X-Forwarded-For: 10.9.9.9\r\nX-Real-IP: 10.9.9.9\r\nForwarded: for=10.9.9.9\r\n")
    assert [d["real_ip"] for d in live.state()["home"] if d["real_ip"]] == ["127.0.0.1"]
    assert "10.9.9.9" not in str(live.state())


def test_the_real_and_the_decoy_camera_give_the_same_page(live):
    ask = GET % b"Accept: text/html\r\n"
    assert live.send("camera", ask) == live.send("decoy_camera", ask)


def test_nobody_answers_on_an_address_without_a_device(live):
    taken = {live.port(key) for key in live.lab.home.hosts}
    port = next(p for p in range(live.base + 2, live.base + 64) if p not in taken)
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(GET % b"")
        assert read_all(s) == b""
    assert live.real_events()[-1]["outcome"] == "timeout"


def test_every_planned_port_listens(live):
    for port in range(live.base + 2, live.base + 64):
        socket.create_connection(("127.0.0.1", port), timeout=2).close()


@pytest.mark.parametrize(
    "bad",
    [
        b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03",  # a browser trying https
        b"nonsense\r\n\r\n",
        b"GET http://elsewhere/ HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET /" + b"a" * 500 + b" HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: x\r\nX: " + b"a" * 20_000 + b"\r\n\r\n",
        b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: 5000\r\n\r\n" + b"a" * 5000,
        b"GET / HTTP/1.1\r\nHo",  # half sent, then silence
        b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 50\r\n\r\nhalf",
        b"",
    ],
)
def test_a_bad_request_gets_nothing_and_harms_nothing(live, bad):
    started = time.monotonic()
    assert not live.send("camera", bad).startswith(b"HTTP/1.1 200")
    assert time.monotonic() - started < 3
    assert live.real_events() == []
    assert live.send("camera").startswith(b"HTTP/1.1 200")


def test_a_slow_sender_does_not_hold_up_anyone(make_live):
    live = make_live(live_seconds_per_request=5)
    with socket.create_connection(("127.0.0.1", live.port("camera")), timeout=5) as slow:
        slow.sendall(b"GET / HT")
        started = time.monotonic()
        assert live.send("camera").startswith(b"HTTP/1.1 200")
        assert live.state()
        assert time.monotonic() - started < 1


def test_one_sender_cannot_hold_many_connections(make_live):
    live = make_live(live_seconds_per_request=5, live_connections_per_sender=3)
    held = [socket.create_connection(("127.0.0.1", live.port("camera")), timeout=5) for _ in range(3)]
    time.sleep(0.2)
    assert live.send("camera") == b""
    for s in held:
        s.close()
    time.sleep(0.2)
    assert live.send("camera").startswith(b"HTTP/1.1 200")


def test_too_many_requests_get_no_answer(make_live):
    live = make_live(live_requests_per_minute_per_sender=2)
    answers = [live.send("camera") for _ in range(3)]
    assert [bool(a) for a in answers] == [True, True, False]


def ask(live, sender, key="camera"):
    return live.app.state.live.answer(sender, live.port(key), Request("GET", "/"))


def test_each_computer_keeps_its_place_and_a_third_gets_no_answer(live):
    for sender in ("172.20.10.4", "172.20.10.5", "172.20.10.4"):
        assert ask(live, sender).status == 200
    assert ask(live, "172.20.10.6") is None
    state = live.state()
    places = {d["real_ip"]: d["label"] for d in state["home"] if d["real_ip"]}
    assert places == {"172.20.10.4": "Unknown device 1", "172.20.10.5": "Unknown device 2"}
    assert state["live"]["refused"] == ["172.20.10.6"]


def test_a_reset_forgets_the_computers_but_keeps_the_address(live):
    ask(live, "172.20.10.4")
    before = live.state()["live"]["address"]
    after = live.api.post("/api/session/reset", headers=live.headers).json()
    assert after["live"]["address"] == before
    assert not any(d["real_ip"] for d in after["home"])
    ask(live, "172.20.10.5")
    assert [d["label"] for d in live.state()["home"] if d["real_ip"]] == ["Unknown device 1"]


def test_only_real_computers_send_home_traffic(live):
    live.app.state.labs.run_traffic()
    assert [e for e in live.state()["events"] if e["origin"] == "home"] == []
    for path in ("/api/attack/scan", "/api/scenario/door"):
        assert live.api.post(path, headers=live.headers).status_code == 409
    plug = live.api.post(
        "/api/home/attacker/connection", headers=live.headers, json={"connected": True}
    )
    assert plug.status_code == 409


def test_the_dashboard_answers_only_to_this_computers_own_name(live):
    assert live.api.get("/api/health", headers={"Host": "evil.example"}).status_code == 400


def test_two_browser_windows_see_the_same_home(live):
    assert live.api.post("/api/session").json()["token"] == live.token


@pytest.mark.parametrize("wrong", ["8.8.8.8", "0.0.0.0", "127.0.0.1", "nonsense"])
def test_it_never_listens_on_a_public_or_wildcard_address(wrong):
    with pytest.raises(ValueError):
        private_address(wrong)


# --- Stage 2: a real attacker on another computer, step by step -----------------

import base64
import json as jsonlib


def http(live, port, path, method="GET", login=None, key=None):
    """One real HTTP request over a socket, like the attacker program sends."""
    headers = [b"Host: x", b"Accept: application/json"]
    if login:
        raw = base64.b64encode(f"{login[0]}:{login[1]}".encode()).decode()
        headers.append(f"Authorization: Basic {raw}".encode())
    if key:
        headers.append(f"X-Key: {key}".encode())
    request = f"{method} {path} HTTP/1.1\r\n".encode() + b"\r\n".join(headers) + b"\r\n\r\n"
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(request)
        answer = read_all(s)
    if not answer:
        return None  # blocked or nothing there: not one byte
    head, _, body = answer.partition(b"\r\n\r\n")
    status = int(head.split(b" ", 2)[1])
    try:
        parsed = jsonlib.loads(body)
    except ValueError:
        parsed = {}
    return status, parsed


class Laptop:
    """Plays the attacker program over real sockets from one address into one server."""

    def __init__(self, live, sender="172.20.10.4"):
        self.live = live
        self.sender = sender
        self.devices = []  # (port, type), both cameras kept, as the real program does
        self.key = None

    def _send(self, port, path, method="GET", login=None, key=None):
        if self.sender == "127.0.0.1":
            return http(self.live, port, path, method, login, key)
        reply = self.live.app.state.live.answer(self.sender, port, _request(method, path, login, key))
        return None if reply is None else (reply.status, dict(reply.body))

    def search(self):
        found = []
        for port in range(self.live.base + 2, self.live.base + 64):
            answer = self._send(port, "/info")
            if answer and answer[0] == 200:
                found.append((port, answer[1].get("type")))
        self.devices = found or self.devices

    def passwords(self):
        self.logged_in = []
        for port, _ in self.devices:
            answer = self._send(port, "/login", "POST", login=("admin", "admin"))
            if answer and answer[0] == 200:
                self.logged_in.append(port)

    def files(self):
        for port in getattr(self, "logged_in", []):
            listing = self._send(port, "/files", login=("admin", "admin"))
            for name in (listing[1].get("files", []) if listing and listing[0] == 200 else []):
                opened = self._send(port, f"/files/{name}", login=("admin", "admin"))
                text = opened[1].get("text", "") if opened and opened[0] == 200 else ""
                for line in str(text).splitlines():
                    if line.startswith("lock_token = "):
                        self.key = line.split(" = ", 1)[1]

    def use_key(self):
        for port, kind in self.devices:
            if kind == "lock":
                self._send(port, "/unlock", "POST", key=self.key)

    @property
    def ports(self):
        return {kind: port for port, kind in self.devices}

    def score(self):
        incidents = self.live.state()["incidents"]
        return max((i["score"] for i in incidents), default=0)


def _request(method, path, login, key):
    from sentinel.network import Request
    user, pwd = (login or (None, None))
    return Request(method, path, user, pwd, key)


def test_the_real_attack_reaches_the_simulation_scores_then_blocks(live):
    laptop = Laptop(live, sender="127.0.0.1")
    laptop.search()
    assert laptop.score() == 15
    laptop.passwords()
    assert laptop.score() == 65
    laptop.files()
    assert laptop.score() == 65
    assert laptop.key and laptop.key.startswith("lk_")
    laptop.use_key()
    assert laptop.score() == 80

    actions = live.state()["actions"]
    block = next(a for a in actions if a["kind"] == "block")
    assert block["status"] == "active" and not block["household"]


def test_a_blocked_computer_gets_no_byte_on_any_port(live):
    laptop = Laptop(live, sender="127.0.0.1")
    for step in (laptop.search, laptop.passwords, laptop.files, laptop.use_key):
        step()
    assert laptop.score() == 80
    # Every one of the 62 ports now answers with nothing at all.
    for port in range(live.base + 2, live.base + 64):
        assert http(live, port, "/info") is None


def test_undo_lets_the_computer_through_again(live):
    laptop = Laptop(live, sender="127.0.0.1")
    for step in (laptop.search, laptop.passwords, laptop.files, laptop.use_key):
        step()
    block = next(a for a in live.state()["actions"] if a["kind"] == "block")
    live.api.post(f"/api/actions/{block['id']}/undo", headers=laptop_headers(live))
    assert http(live, laptop.live.base + camera_octet(live), "/info")[0] == 200


def test_a_second_computer_keeps_working_while_the_first_is_blocked(make_live):
    live = make_live()
    first = Laptop(live, sender="172.20.10.4")
    for step in (first.search, first.passwords, first.files, first.use_key):
        step()
    assert first.score() == 80
    # A different real address lands in the second place and is untouched.
    second = Laptop(live, sender="172.20.10.5")
    second.search()
    camera = second.ports["camera"]
    assert second._send(camera, "/info")[0] == 200
    assert first._send(first.ports["camera"], "/info") is None


def camera_octet(live):
    return int(live.lab.home.ip("camera").rpartition(".")[2])


def laptop_headers(live):
    return {"Authorization": f"Bearer {live.app.state.live.session()[0]}"}


# --- Stage 3: the webcam and the decoy room ------------------------------------

from sentinel.webcam import Webcam


def html(live, port, path="/"):
    return http_raw(live, port, "GET", path, [b"Accept: text/html"])


def http_raw(live, port, method, path, extra_headers, login=None):
    headers = [b"Host: x", *extra_headers]
    if login:
        raw = base64.b64encode(f"{login[0]}:{login[1]}".encode()).decode()
        headers.append(f"Authorization: Basic {raw}".encode())
    request = f"{method} {path} HTTP/1.1\r\n".encode() + b"\r\n".join(headers) + b"\r\n\r\n"
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(request)
        answer = read_all(s)
    if not answer:
        return None
    head, _, body = answer.partition(b"\r\n\r\n")
    status = int(head.split(b" ", 2)[1])
    ctype = next((l.split(b": ", 1)[1] for l in head.split(b"\r\n") if l.lower().startswith(b"content-type")), b"")
    return status, ctype.decode(), body


def snapshot(live, port, login=("admin", "admin")):
    return http_raw(live, port, "GET", "/snapshot", [b"Accept: image/*"], login=login)


def test_the_camera_address_serves_a_login_page_not_a_device_page(live):
    status, ctype, body = html(live, live.base + camera_octet(live))
    assert status == 200 and ctype.startswith("text/html")
    assert b"Show camera" in body and b"Camera" in body


def test_without_a_login_the_snapshot_is_refused(live):
    status, _, _ = snapshot(live, live.base + camera_octet(live), login=None)
    assert status == 401


def test_without_a_capturer_a_labelled_test_picture_is_shown_never_a_blank(live):
    live.app.state.live.set_camera(True)
    assert live.state()["live"]["camera"]["status"] == "test"
    status, ctype, body = snapshot(live, live.base + camera_octet(live))
    assert status == 200 and ctype == "image/svg+xml"
    assert b"not a real camera" in body


def test_the_camera_is_off_until_the_owner_turns_it_on(live):
    status, ctype, body = snapshot(live, live.base + camera_octet(live))
    assert status == 200 and b"camera is off" in body.lower()


def test_after_diversion_the_same_address_shows_the_empty_room(live):
    laptop = Laptop(live, sender="127.0.0.1")
    live.app.state.live.set_camera(True)
    laptop.search()
    laptop.passwords()  # score passes 50, so the real camera is now diverted
    assert laptop.score() >= 50
    port = live.base + camera_octet(live)
    status, ctype, body = snapshot(live, port)  # same address as before
    assert status == 200 and ctype == "image/svg+xml"
    assert b"No motion" in body and b"not a real camera" not in body


def test_the_decoy_room_and_the_real_view_never_say_which_is_which(live):
    live.app.state.live.set_camera(True)
    real = snapshot(live, live.base + camera_octet(live))
    decoy_octet = int(live.lab.home.ip("decoy_camera").rpartition(".")[2])
    decoy = snapshot(live, live.base + decoy_octet)
    for _, _, body in (real, decoy):
        assert b"decoy" not in body.lower() and b"fake" not in body.lower()
    assert b"No motion" in decoy[2]


def test_a_blocked_computer_gets_no_picture(live):
    laptop = Laptop(live, sender="127.0.0.1")
    live.app.state.live.set_camera(True)
    for step in (laptop.search, laptop.passwords, laptop.files, laptop.use_key):
        step()
    assert snapshot(live, live.base + camera_octet(live)) is None


def test_the_camera_control_is_refused_outside_live_mode(make_api):
    _, api = make_api()
    token = api.post("/api/session").json()["token"]
    answer = api.post("/api/live/camera", headers={"Authorization": f"Bearer {token}"}, json={"on": True})
    assert answer.status_code == 409


JPEG = b"\xff\xd8" + b"webcam-frame" * 200 + b"\xff\xd9"


class FakeCapturer:
    """Stands in for imagesnap: delivers a real-looking JPEG until stopped."""

    def __init__(self, data=JPEG):
        self.data = data

    def capture(self, stop, deliver):
        while not stop.wait(0.02):
            if self.data is not None:
                deliver(self.data)


def test_a_fake_capturer_gives_a_live_state_and_real_frame():
    cam = Webcam(capturers=[FakeCapturer()])
    try:
        cam.turn(True)
        for _ in range(100):
            if cam.state == "live":
                break
            time.sleep(0.02)
        assert cam.state == "live"
        assert cam.frame() == JPEG
    finally:
        cam.turn(False)
    assert cam.state == "off" and cam.frame() is None


def test_turning_the_webcam_off_stops_it_and_forgets_the_frame():
    cam = Webcam(capturers=[FakeCapturer()])
    cam.turn(True)
    time.sleep(0.2)
    cam.turn(False)
    assert cam.frame() is None and cam.state == "off"


def test_a_half_written_or_tiny_frame_is_never_shown_as_a_picture():
    from sentinel.webcam import valid_jpeg
    assert not valid_jpeg(b"\xff\xd8tiny\xff\xd9")  # too small
    assert not valid_jpeg(b"\xff\xd8" + b"x" * 5000)  # no end marker (still being written)
    assert valid_jpeg(JPEG)
    cam = Webcam(capturers=[FakeCapturer(data=b"\xff\xd8truncated")])  # never a whole JPEG
    try:
        cam.turn(True)
        time.sleep(0.3)
        assert cam.state == "test" and cam.frame() is None  # test picture, not a blank
    finally:
        cam.turn(False)


def test_a_real_jpeg_reaches_the_snapshot_when_the_camera_is_live(live):
    live.app.state.live._webcam = Webcam(capturers=[FakeCapturer()])
    live.app.state.live.set_camera(True)
    for _ in range(100):
        if live.state()["live"]["camera"]["status"] == "live":
            break
        time.sleep(0.02)
    assert live.state()["live"]["camera"]["status"] == "live"
    status, ctype, body = snapshot(live, live.base + camera_octet(live))
    assert status == 200 and ctype == "image/jpeg" and body == JPEG


# --- Stage 3 follow-up: the smooth MJPEG video stream --------------------------

from sentinel.views import _asset


def stream(live, port, creds=("admin", "admin"), seconds=1.5):
    """Open the video stream, read a little, close. Returns (status, ctype, [jpeg...])."""
    if creds:
        k = base64.b64encode(f"{creds[0]}:{creds[1]}".encode()).decode()
        target = "/stream?k=" + k
    else:
        target = "/stream"
    request = f"GET {target} HTTP/1.1\r\nHost: x\r\nAccept: image/*\r\n\r\n".encode()
    buf = b""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(request)
        s.settimeout(seconds)
        try:
            while len(buf) < 2_000_000:
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf += chunk
                if buf.count(b"--frame") >= 3:
                    break
        except TimeoutError:
            pass
    if not buf:
        return None
    head, _, body = buf.partition(b"\r\n\r\n")
    status = int(head.split(b" ", 2)[1])
    ctype = next((l.split(b": ", 1)[1].decode() for l in head.split(b"\r\n")
                  if l.lower().startswith(b"content-type")), "")
    parts, i = [], 0
    while True:
        a = body.find(b"\xff\xd8", i)
        if a < 0:
            break
        b = body.find(b"\xff\xd9", a + 2)
        if b < 0:
            break
        parts.append(body[a:b + 2])
        i = b + 2
    return status, ctype, parts


def live_camera(live):
    """Give the live home a camera that really produces frames (a fake capturer)."""
    cam = Webcam(capturers=[FakeCapturer()])
    live.app.state.live._webcam = cam
    live.app.state.live.set_camera(True)
    for _ in range(100):
        if live.state()["live"]["camera"]["status"] == "live":
            return
        time.sleep(0.02)
    raise AssertionError("the fake camera never went live")


def test_the_stream_is_mjpeg_video_of_the_real_camera(live):
    live_camera(live)
    status, ctype, parts = stream(live, live.base + camera_octet(live))
    assert status == 200 and ctype.startswith("multipart/x-mixed-replace")
    assert JPEG in parts  # the real webcam frames, many of them


def test_the_stream_needs_the_login(live):
    live_camera(live)
    assert stream(live, live.base + camera_octet(live), creds=None) is None


def test_the_stream_swaps_to_the_empty_room_when_diverted(live):
    live_camera(live)
    laptop = Laptop(live, sender="127.0.0.1")
    laptop.search()
    laptop.passwords()  # score passes 50: the real camera is diverted now
    assert laptop.score() >= 50
    status, ctype, parts = stream(live, live.base + camera_octet(live))
    assert status == 200
    assert _asset("decoy_room") in parts  # the empty room, as video
    assert JPEG not in parts  # never the real webcam once diverted


def test_a_blocked_computer_gets_no_video(live):
    live_camera(live)
    laptop = Laptop(live, sender="127.0.0.1")
    for step in (laptop.search, laptop.passwords, laptop.files, laptop.use_key):
        step()
    assert stream(live, live.base + camera_octet(live)) is None  # not one byte


def test_the_stream_shows_the_test_picture_when_no_camera_can_be_read(live):
    live.app.state.live.set_camera(True)  # harness has no capturer: state is "test"
    assert live.state()["live"]["camera"]["status"] == "test"
    status, ctype, parts = stream(live, live.base + camera_octet(live))
    assert status == 200 and _asset("test_picture") in parts
