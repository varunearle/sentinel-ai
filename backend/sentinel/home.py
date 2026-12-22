"""One simulated home: the devices, how they behave, and their normal traffic.

Everything here is synthetic configuration. Models, firmware versions and
passwords are invented for the lab. Discovery and the vulnerability checks must
never import this module: they only learn what the devices answer.
"""

import logging
import random
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from typing import Any

from .boards import LockKeys
from .deception import BAIT_PATH, DECOY_LOGIN, Honeytokens, decoy_camera_handler
from .network import Gateway, Host, Link, Request, Response, Service

log = logging.getLogger("sentinel")

CAMERA_LOGIN = ("admin", "admin")  # left at the factory default on purpose
LOCK_LOGIN = ("owner", "lab-lock-7Qv2-Ridge")
SPEAKER_LOGIN = ("owner", "lab-speaker-4Hx9-Cedar")
HUB_LOGIN = ("owner", "lab-hub-8Tn3-Slate")

# Pretend internet servers, on addresses reserved for documentation.
SPEAKER_CLOUD_IP = "198.51.100.10"
UNKNOWN_SERVER_IP = "203.0.113.50"


def device_handler(
    server: str,
    info: Mapping[str, Any],
    pages: Mapping[str, Mapping[str, Any]],
    login: tuple[str, str] | None,
    actions: Mapping[str, Callable[[], Mapping[str, Any]]] | None = None,
) -> Callable[[Request], Response]:
    """A small device web server. Pages need the login when one is set."""

    def allowed(request: Request) -> bool:
        return login is None or (request.username, request.password) == login

    front = {k: info[k] for k in ("type", "model") if k in info}

    def handle(request: Request) -> Response:
        if request.method == "GET" and request.path == "/":
            return Response(200, front, server)
        if request.method == "GET" and request.path == "/info":
            return Response(200, info, server)
        if request.method == "POST" and request.path == "/login" and login:
            return Response(200 if allowed(request) else 401, {}, server)
        if request.method == "GET" and request.path in pages:
            if not allowed(request):
                return Response(401, {}, server)
            return Response(200, pages[request.path], server)
        if request.method == "POST" and actions and request.path in actions:
            if not allowed(request):
                return Response(401, {}, server)
            return Response(200, actions[request.path](), server)
        if request.path.startswith("/files/") and login and not allowed(request):
            return Response(401, {}, server)
        return Response(404, {}, server)

    return handle


def build_hosts(
    honeytokens: Honeytokens | None = None, lock_keys: LockKeys | None = None
) -> tuple[Host, ...]:
    camera = device_handler(
        "LabCam-httpd",
        {"type": "camera", "model": "LabCam C1", "firmware": "1.2.0"},
        {
            "/snapshot": {"image": "simulated frame"},
            "/status": {"recording": True},
            "/files": {"files": ["motion-log.txt"]},
            "/files/motion-log.txt": {"text": "No motion recorded."},
        },
        CAMERA_LOGIN,
    )
    lock_server = device_handler(
        "LabLock-httpd",
        {"type": "lock", "model": "LabLock L2", "firmware": "3.1.4"},
        {"/status": {"locked": True}},
        LOCK_LOGIN,
        # Needs the owner's login. A token alone never opens it.
        {"/unlock": lambda: {"locked": False, "locks_again_after_seconds": 5}},
    )

    def lock(request: Request) -> Response:
        if lock_keys and (request.method, request.path) == ("POST", "/unlock"):
            try:
                lock_keys.read(request)
            except Exception:
                # Only the virtual board needs this. The request and its record must go on.
                log.exception("the lock's key could not be read for its board")
        return lock_server(request)

    bulb_state = {"on": True, "brightness": 70}

    def toggle_bulb() -> Mapping[str, Any]:
        bulb_state["on"] = not bulb_state["on"]
        return bulb_state

    bulb = device_handler(
        "LabBulb-httpd",
        {"type": "bulb", "model": "LabBulb B1", "firmware": "2.0.1"},
        {"/state": bulb_state},
        None,  # no login at all, on purpose
        {"/toggle": toggle_bulb},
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
    decoy = decoy_camera_handler(honeytokens or Honeytokens())
    # 02:... addresses are locally administered, so they name no real vendor.
    return (
        Host("hub", "Home hub", "02:5e:00:00:00:10", "labhub", (Service(443, True, hub),)),
        Host("camera", "Smart camera", "02:5e:00:00:00:21", "labcam", (Service(80, False, camera),)),
        Host("decoy_camera", "Decoy camera", "02:5e:00:00:00:27", "labcam-2", (Service(80, False, decoy),)),
        Host("lock", "Smart lock", "02:5e:00:00:00:22", "lablock", (Service(443, True, lock),)),
        Host("bulb", "Smart bulb", "02:5e:00:00:00:23", "labbulb", (Service(80, False, bulb),)),
        Host("speaker", "Smart speaker", "02:5e:00:00:00:24", "labspeaker", (Service(8443, True, speaker),)),
        Host("owner_phone", "Owner's phone", "02:5e:00:00:00:50", "owner-phone"),
        Host("guest_phone", "Guest phone", "02:5e:00:00:00:51", "guest-phone"),
        Host("attacker", "Attacker's laptop", "02:5e:00:00:00:66", "laptop"),
    )


# Hardware addresses the owner has registered. Anything else is unknown.
STARTS_DISCONNECTED = ("guest_phone", "attacker")
# In live mode, the places on the map for real computers, in the order they appear.
LIVE_PLACES = ("attacker", "guest_phone")
REGISTERED_MACS = frozenset(h.mac for h in build_hosts() if h.key not in STARTS_DISCONNECTED)
DECOY_MACS = frozenset(h.mac for h in build_hosts() if h.key == "decoy_camera")

# Who normally talks to whom. The bulb is shared by everyone in the house.
EXPECTED_TRAFFIC = {
    "owner_phone": ("hub", "camera", "lock", "bulb", "speaker"),
    "hub": ("camera", "lock", "bulb", "speaker"),
}
SHARED_DEVICES = ("bulb",)
EXPECTED_OUTBOUND = (("speaker", SPEAKER_CLOUD_IP),)


@dataclass(frozen=True)
class Routine:
    sender: str
    target: str  # a device key, or the address of an internet server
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
    Routine("speaker", SPEAKER_CLOUD_IP, 443, True, "/news", None),
)


class Home:
    def __init__(self, rng: random.Random, *, live: bool = False) -> None:
        self.gateway = Gateway(rng)
        self.honeytokens = Honeytokens()
        self.lock_keys = LockKeys()
        self.hosts = {h.key: h for h in build_hosts(self.honeytokens, self.lock_keys)}
        if live:
            # Nothing is known about a real computer until it does something.
            for number, key in enumerate(LIVE_PLACES, 1):
                self.hosts[key] = replace(
                    self.hosts[key], label=f"Unknown device {number}", hostname=""
                )
        self._links: dict[str, Link] = {}
        self._online: set[str] = set()
        self._next_routine = 0
        for key in self.hosts:
            # Every device gets an address once, so routines know where to call.
            self.set_connected(key, True)
        for key in STARTS_DISCONNECTED:
            self.set_connected(key, False)
        for ip, page in ((SPEAKER_CLOUD_IP, "/news"), (UNKNOWN_SERVER_IP, "/collect")):
            server = device_handler("web", {}, {page: {}}, None)
            self.gateway.add_outside_server(
                ip, Host(ip, ip, "", ip, (Service(443, True, server),))
            )

    def ip(self, key: str) -> str:
        return self._links[key].ip

    def link(self, key: str) -> Link:
        return self._links[key]

    def is_connected(self, key: str) -> bool:
        return key in self._online

    def service_at(self, ip: str) -> Service | None:
        """What the device on this address offers. Each device here offers one service at most."""
        host = next((h for key, h in self.hosts.items() if self.ip(key) == ip), None)
        return host.services[0] if host and host.services else None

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
            self._links[routine.target].ip if routine.target in self._links else routine.target,
            routine.port,
            Request("GET", routine.path, username, password),
            tls=routine.tls,
        )

    # Scenarios a visitor can start

    def run_guest_visit(self) -> None:
        """A guest uses the bulb and mistypes the speaker's password twice."""
        self.set_connected("guest_phone", True)
        guest = self._links["guest_phone"]
        bulb, speaker = self.ip("bulb"), self.ip("speaker")
        guest.request(bulb, 80, Request("GET", "/state"), tls=False)
        guest.request(bulb, 80, Request("POST", "/toggle"), tls=False)
        for typo in ("lab-speaker-4Hx9-Ceder", "lab-speaker-4Hx9-cedar"):
            guest.request(speaker, 8443, Request("POST", "/login", "owner", typo), tls=True)

    def run_owner_opens_door(self) -> None:
        """The owner's phone opens the lock with the owner's login, like any other request."""
        self.set_connected("owner_phone", True)
        request = Request("POST", "/unlock", *LOCK_LOGIN)
        self._links["owner_phone"].request(self.ip("lock"), 443, request, tls=True)

    def run_phone_misuse(self) -> None:
        """An infected owner's phone opens the bait file and uses its token on the lock."""
        self.set_connected("owner_phone", True)
        phone = self._links["owner_phone"]
        bait = Request("GET", BAIT_PATH, *DECOY_LOGIN)
        response = phone.request(self.ip("decoy_camera"), 80, bait, tls=False).response
        text = str(response.body.get("text", "")) if response else ""
        if match := re.search(r"^lock_token = (\S{1,80})$", text, re.MULTILINE):
            request = Request("POST", "/unlock", token=match.group(1))
            phone.request(self.ip("lock"), 443, request, tls=True)

    def reachable_besides_cameras(self) -> list[tuple[str, int, bool]]:
        """Connected devices a test request can go to: address, port, TLS."""
        return [
            (self.ip(key), host.services[0].port, host.services[0].tls)
            for key, host in self.hosts.items()
            if host.services and self.is_connected(key) and "camera" not in key
        ]

    def run_unknown_upload(self) -> None:
        """The speaker contacts a server it has never needed."""
        self.set_connected("speaker", True)
        self._links["speaker"].request(
            UNKNOWN_SERVER_IP, 443, Request("GET", "/collect"), tls=True
        )
