"""The decoy camera and the honeytokens it hands out.

The decoy answers exactly like the real camera and holds nothing real. One of
its files carries a honeytoken: a made-up credential that opens nothing. A new
one is made each time the file is read, so a later use points back to the exact
request that took it. Nothing the decoy sends may give away that it is a decoy.
"""

import secrets
from collections.abc import Callable
from dataclasses import dataclass, field

from .network import Request, Response, fingerprint, now_iso

DECOY_LOGIN = ("admin", "admin")
BAIT_PATH = "/files/home-backup.cfg"
MAX_USES_LISTED = 50


@dataclass
class Honeytoken:
    number: int
    sha256: str
    hint: str  # last characters, so the owner can recognise it
    source_ip: str
    path: str
    event: int
    created_at: str
    uses: list[int] = field(default_factory=list)


class Honeytokens:
    """Register of issued tokens. The value itself is not kept, only its hash."""

    def __init__(self) -> None:
        self._by_hash: dict[str, Honeytoken] = {}
        self._by_event: dict[int, Honeytoken] = {}
        self._changed: dict[int, Honeytoken] = {}

    def issue(self, source_ip: str, path: str, event: int) -> str:
        value = f"lk_{secrets.token_hex(16)}"
        token = Honeytoken(
            number=len(self._by_hash) + 1,
            sha256=fingerprint(value),
            hint=value[-4:],
            source_ip=source_ip,
            path=path,
            event=event,
            created_at=now_iso(),
        )
        self._by_hash[token.sha256] = token
        self._by_event[event] = token
        self._changed[token.number] = token
        return value

    def find(self, sha256: str | None) -> Honeytoken | None:
        return self._by_hash.get(sha256) if sha256 else None

    def issued_in(self, event: int) -> Honeytoken | None:
        return self._by_event.get(event)

    def record_use(self, token: Honeytoken, event: int) -> None:
        if len(token.uses) < MAX_USES_LISTED:
            token.uses.append(event)
            self._changed[token.number] = token

    def take_changed(self) -> list[Honeytoken]:
        """Tokens issued or used since the last call, for storage."""
        changed, self._changed = list(self._changed.values()), {}
        return changed


def decoy_camera_handler(tokens: Honeytokens) -> Callable[[Request], Response]:
    server = "LabCam-httpd"
    pages = {
        "/snapshot": {"image": "simulated frame"},
        "/status": {"recording": True},
        "/files": {"files": ["motion-log.txt", "home-backup.cfg"]},
        "/files/motion-log.txt": {"text": "No motion recorded."},
    }

    def handle(request: Request) -> Response:
        if request.method == "GET" and request.path == "/":
            return Response(200, {"type": "camera", "model": "LabCam C1"}, server)
        if request.method == "GET" and request.path == "/info":
            info = {"type": "camera", "model": "LabCam C1", "firmware": "1.2.0"}
            return Response(200, info, server)
        allowed = (request.username, request.password) == DECOY_LOGIN
        if request.method == "POST" and request.path == "/login":
            return Response(200 if allowed else 401, {}, server)
        if request.method == "GET" and (request.path in pages or request.path == BAIT_PATH):
            if not allowed:
                return Response(401, {}, server)
            if request.path == BAIT_PATH:
                return Response(200, {"text": _backup_file(tokens, request)}, server)
            return Response(200, pages[request.path], server)
        if request.path.startswith("/files/") and not allowed:
            return Response(401, {}, server)
        return Response(404, {}, server)

    return handle


def _backup_file(tokens: Honeytokens, request: Request) -> str:
    if request.source_ip is None or request.event_seq is None:
        raise RuntimeError("the request did not come through the gateway")
    value = tokens.issue(request.source_ip, request.path, request.event_seq)
    return f"[home]\nname = Main house\n\n[lock]\nmodel = LabLock L2\nlock_token = {value}\n"
