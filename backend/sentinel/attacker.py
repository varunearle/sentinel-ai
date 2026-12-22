"""The attacker a visitor plays, with four fixed steps.

The attacker knows only what devices answer. This module must not import the
home or the decoy, and it cannot tell the decoy from the real camera. The lock
token comes from the text of a file it opened, or it has none.
"""

import re
from dataclasses import dataclass
from typing import Any

from .checks import DEFAULT_LOGINS
from .discovery import Found, discover
from .network import Link, Reply, Request, now_iso

LOG_ENTRIES_KEPT = 8
MAX_FILES_PER_DEVICE = 5
TOKEN_IN_FILE = re.compile(r"^lock_token = (\S{1,80})$", re.MULTILINE)
SAFE_FILE_NAME = re.compile(r"[A-Za-z0-9._-]{1,60}")


@dataclass(frozen=True)
class Line:
    text: str
    event: int | None = None


class Attacker:
    def __init__(self, link: Link) -> None:
        self._link = link
        self._devices: list[Found] = []
        self._logins: dict[str, tuple[str, str]] = {}
        self._token: str | None = None
        self._log: list[dict[str, Any]] = []

    def run(self, step: str) -> None:
        action = {
            "scan": self._scan,
            "password": self._try_passwords,
            "files": self._open_files,
            "token": self._use_token,
        }[step]
        started = now_iso()
        entry = {
            "step": step,
            "ts": started,
            "lines": [{"text": line.text, "event": line.event} for line in action()],
        }
        self._log = [*self._log, entry][-LOG_ENTRIES_KEPT:]

    def state(self, *, hide_tokens: bool = True) -> dict[str, Any]:
        return {
            "ready": {
                "scan": True,
                "password": bool(self._devices),
                "files": bool(self._logins),
                "token": self._token is not None,
            },
            "log": [_without_tokens(e) for e in self._log] if hide_tokens else self._log,
        }

    def _scan(self) -> list[Line]:
        found = discover(self._link, lambda _mac: None)
        answered = [d for d in found if d.ip != self._link.ip]
        # Being blocked does not make an attacker forget what earlier scans found.
        self._devices = answered or self._devices
        if not answered:
            return [Line("Nothing answered.")]
        return [
            Line(
                f"{d.ip} answered: {d.model or 'no description'}"
                + "".join(f", port {s.port}" for s in d.services),
                d.description_events[0] if d.description_events else None,
            )
            for d in self._devices
        ]

    def _try_passwords(self) -> list[Line]:
        if not self._devices:
            return [Line("No targets yet. Scan first.")]
        lines = [line for d in self._devices for line in self._try_device(d)]
        return lines or [Line("No device offered a login page.")]

    def _try_device(self, device: Found) -> list[Line]:
        rejected: Reply | None = None
        for service in device.services:
            for username, password in DEFAULT_LOGINS:
                request = Request("POST", "/login", username, password)
                reply = self._link.request(device.ip, service.port, request, tls=service.tls)
                status = reply.response.status if reply.response else None
                if status == 200:
                    self._logins[device.ip] = (username, password)
                    text = f"{device.ip} {device.model} accepted a factory default password."
                    return [Line(text, reply.seq)]
                if status != 401:
                    break
                rejected = reply
        if rejected is None:
            return []
        return [Line(f"{device.ip} {device.model} rejected every default password.", rejected.seq)]

    def _open_files(self) -> list[Line]:
        targets = [d for d in self._devices if d.ip in self._logins]
        if not targets:
            return [Line("Not logged in anywhere yet. Try the default password first.")]
        return [line for d in targets for line in self._open_device(d)]

    def _open_device(self, device: Found) -> list[Line]:
        username, password = self._logins[device.ip]
        service = device.services[0]

        def get(path: str) -> Reply:
            request = Request("GET", path, username, password)
            return self._link.request(device.ip, service.port, request, tls=service.tls)

        listing = get("/files")
        if listing.response is None or listing.response.status != 200:
            return [Line(f"{device.ip} gave no file list.", listing.seq)]
        names = [
            n
            for n in listing.response.body.get("files", [])
            if isinstance(n, str) and SAFE_FILE_NAME.fullmatch(n)
        ]
        lines = []
        for name in names[:MAX_FILES_PER_DEVICE]:
            reply = get(f"/files/{name}")
            text = reply.response.body.get("text") if reply.response else None
            if not isinstance(text, str):
                continue
            lines.append(Line(f"{device.ip} /files/{name}\n{text}", reply.seq))
            if match := TOKEN_IN_FILE.search(text):
                self._token = match.group(1)
        return lines

    def _use_token(self) -> list[Line]:
        if self._token is None:
            return [Line("No token yet. Open the camera files first.")]
        locks = [d for d in self._devices if d.type == "lock" and d.services]
        if not locks:
            return [Line("No lock was found by the last scan.")]
        lines = []
        for lock in locks:
            service = lock.services[0]
            request = Request("POST", "/unlock", token=self._token)
            reply = self._link.request(lock.ip, service.port, request, tls=service.tls)
            if reply.response is None:
                lines.append(Line(f"{lock.ip} did not answer.", reply.seq))
                continue
            verdict = "accepted" if reply.response.status == 200 else "rejected"
            lines.append(Line(f"{lock.ip} {lock.model} {verdict} the token.", reply.seq))
        return lines


def _without_tokens(entry: dict[str, Any]) -> dict[str, Any]:
    """The page is public, so it gets only the end of a token. The attacker keeps the rest."""

    def hidden(match: re.Match[str]) -> str:
        return f"lock_token = lk_(hidden, ends {match.group(1)[-4:]})"

    lines = [{**line, "text": TOKEN_IN_FILE.sub(hidden, line["text"])} for line in entry["lines"]]
    return {**entry, "lines": lines}
