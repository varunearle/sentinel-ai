"""One simulated home: the devices, how they behave, and their normal traffic.

Everything here is synthetic configuration. Models, firmware versions and
passwords are invented for the lab. Discovery and the vulnerability checks must
never import this module: they only learn what the devices answer.
"""

import random
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from .network import Gateway, Host, Link, Request, Response, Service

CAMERA_LOGIN = ("admin", "admin")  # left at the factory default on purpose
LOCK_LOGIN = ("owner", "lab-lock-7Qv2-Ridge")
SPEAKER_LOGIN = ("owner", "lab-speaker-4Hx9-Cedar")
HUB_LOGIN = ("owner", "lab-hub-8Tn3-Slate")


def device_handler(
    server: str,
    info: Mapping[str, Any],
    pages: Mapping[str, Mapping[str, Any]],
    login: tuple[str, str] | None,
) -> Callable[[Request], Response]:
    """A small device web server. Pages need the login when one is set."""

    def allowed(request: Request) -> bool:
        return login is None or (request.username, request.password) == login

    def handle(request: Request) -> Response:
        if request.method == "GET" and request.path == "/info":
            return Response(200, info, server)
        if request.method == "POST" and request.path == "/login" and login:
            return Response(200 if allowed(request) else 401, {}, server)
        if request.method == "GET" and request.path in pages:
            if not allowed(request):
                return Response(401, {}, server)
            return Response(200, pages[request.path], server)
        return Response(404, {}, server)

    return handle


def build_hosts() -> tuple[Host, ...]:
    camera = device_handler(
        "LabCam-httpd",
        {"type": "camera", "model": "LabCam C1", "firmware": "1.2.0"},
        {"/snapshot": {"image": "simulated frame"}, "/status": {"recording": True}},
        CAMERA_LOGIN,
    )
    lock = device_handler(
        "LabLock-httpd",
        {"type": "lock", "model": "LabLock L2", "firmware": "3.1.4"},
        {"/status": {"locked": True}},
        LOCK_LOGIN,
    )
    bulb = device_handler(
        "LabBulb-httpd",
        {"type": "bulb", "model": "LabBulb B1", "firmware": "2.0.1"},
        {"/state": {"on": True, "brightness": 70}},
        None,  # no login at all, on purpose
    )
    speaker = device_handler(
        "LabSpeaker-httpd",
        {"type": "speaker", "model": "LabSpeaker S3", "firmware": "4.0.2"},
        {"/volume": {"level": 35}},
        SPEAKER_LOGIN,
    )
    hub = device_handler(
        "LabHub-httpd",
        {"type": "hub", "model": "LabHub H1", "firmware": "5.2.0"},
        {"/status": {"automations": 3}},
        HUB_LOGIN,
    )
    # 02:... addresses are locally administered, so they name no real vendor.
    return (
        Host("hub", "Home hub", "02:5e:00:00:00:10", "labhub", (Service(443, True, hub),)),
        Host("camera", "Smart camera", "02:5e:00:00:00:21", "labcam", (Service(80, False, camera),)),
        Host("lock", "Smart lock", "02:5e:00:00:00:22", "lablock", (Service(443, True, lock),)),
        Host("bulb", "Smart bulb", "02:5e:00:00:00:23", "labbulb", (Service(80, False, bulb),)),
        Host("speaker", "Smart speaker", "02:5e:00:00:00:24", "labspeaker", (Service(8443, True, speaker),)),
        Host("owner_phone", "Owner's phone", "02:5e:00:00:00:50", "owner-phone"),
        Host("guest_phone", "Guest phone", "02:5e:00:00:00:51", "guest-phone"),
    )


# Hardware addresses the owner has registered. Anything else is unknown.
REGISTERED_MACS = frozenset(h.mac for h in build_hosts() if h.key != "guest_phone")
STARTS_DISCONNECTED = ("guest_phone",)


@dataclass(frozen=True)
class Routine:
    sender: str
    target: str
    port: int
    tls: bool
    path: str
    login: tuple[str, str] | None


NORMAL_ROUTINES = (
    Routine("owner_phone", "bulb", 80, False, "/state", None),
    Routine("hub", "lock", 443, True, "/status", LOCK_LOGIN),
    Routine("owner_phone", "camera", 80, False, "/snapshot", CAMERA_LOGIN),
    Routine("hub", "speaker", 8443, True, "/volume", SPEAKER_LOGIN),
    Routine("owner_phone", "hub", 443, True, "/status", HUB_LOGIN),
    Routine("hub", "bulb", 80, False, "/state", None),
)


class Home:
    def __init__(self, rng: random.Random) -> None:
        self.gateway = Gateway(rng)
        self.hosts = {h.key: h for h in build_hosts()}
        self._links: dict[str, Link] = {}
        self._online: set[str] = set()
        self._next_routine = 0
        for key in self.hosts:
            # Every device gets an address once, so routines know where to call.
            self.set_connected(key, True)
        for key in STARTS_DISCONNECTED:
            self.set_connected(key, False)

    def is_connected(self, key: str) -> bool:
        return key in self._online

    def set_connected(self, key: str, connected: bool) -> None:
        host = self.hosts[key]
        if connected:
            self._links[key] = self.gateway.connect_host(host)
            self._online.add(key)
        else:
            self.gateway.disconnect_host(host.mac)
            self._online.discard(key)

    def run_next_routine(self) -> None:
        """Send one piece of normal household traffic, in a fixed rotation."""
        for _ in NORMAL_ROUTINES:
            routine = NORMAL_ROUTINES[self._next_routine]
            self._next_routine = (self._next_routine + 1) % len(NORMAL_ROUTINES)
            if self.is_connected(routine.sender):
                self._send(routine)
                return

    def _send(self, routine: Routine) -> None:
        username, password = routine.login or (None, None)
        self._links[routine.sender].request(
            self._links[routine.target].ip,
            routine.port,
            Request("GET", routine.path, username, password),
            tls=routine.tls,
        )
