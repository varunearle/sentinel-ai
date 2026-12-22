"""What the virtual hardware boards on the page are told.

The boards sit behind the gateway. This queue is filled only from events that
the gateway already recorded as delivered, so a blocked request cannot get in.
Nothing here is read by the detector, the defence or the gateway, and there is
no way to send anything back: what a board answers stays on the visitor's page.
"""

import hashlib
import hmac
import json
import secrets
from collections import Counter, deque
from collections.abc import Iterable
from typing import Any

from .network import Event, Request

ITEMS_KEPT = 200
KEYS_KEPT = 200
FINGERPRINT_LENGTH = 12
BOARDS = ("lock", "bulb", "camera", "decoy_camera")


class LockKeys:
    """Turns the key in a request that reached the lock into a short fingerprint.

    The secret is random for every lab, so a fingerprint cannot be turned back
    into a key, and one lab's fingerprint opens no board in another lab.
    """

    def __init__(self) -> None:
        self._secret = secrets.token_bytes(32)
        self._seen: dict[int, str] = {}  # event -> fingerprint, until the queue takes it

    def fingerprint(self, *, login: tuple[str, str] | None = None, token: str | None = None) -> str:
        key = json.dumps([login, token]).encode()
        return hmac.new(self._secret, key, hashlib.sha256).hexdigest()[:FINGERPRINT_LENGTH]

    def read(self, request: Request) -> None:
        """Called by the lock itself, so only for requests the gateway delivered."""
        if request.event_seq is None:
            return
        login = (request.username, request.password or "") if request.username is not None else None
        self._seen[request.event_seq] = self.fingerprint(login=login, token=request.token)
        if len(self._seen) > KEYS_KEPT:
            del self._seen[next(iter(self._seen))]

    def take(self, seq: int) -> str | None:
        return self._seen.pop(seq, None)


class BoardQueue:
    def __init__(self, addresses: dict[str, str], keys: LockKeys, owner_login: tuple[str, str]) -> None:
        self._board_at = {ip: board for board, ip in addresses.items() if board in BOARDS}
        self._keys = keys
        self._pair = keys.fingerprint(login=owner_login)
        self._items: deque[dict[str, Any]] = deque(maxlen=ITEMS_KEPT)
        self._reached: Counter[str] = Counter()

    def collect(self, events: Iterable[Event]) -> None:
        for event in events:
            if item := self._item(event):
                # A request whose key was lost still counts, but the board cannot be told of it.
                if item["command"] != "UNLOCK" or item["key"]:
                    self._items.append(item)
                # SENTINEL's own scans and tests reach the devices too, but are not counted.
                self._reached[item["board"]] += event.origin == "home" and item["command"] != "STATUS"

    def _item(self, event: Event) -> dict[str, Any] | None:
        if event.protocol != "http" or event.outcome != "answered":
            return None
        if event.decision == "allow":
            board = self._board_at.get(event.dst_ip)
        elif event.decision == "divert":
            # Whatever was asked for, only the fake camera may hear of it.
            board = self._board_at.get(event.diverted_to or "")
            board = board if board == "decoy_camera" else None
        else:
            return None
        if board is None:
            return None
        key = None
        if board in ("camera", "decoy_camera"):
            command = "ANSWER"
        elif board == "bulb":
            command = "TOGGLE" if (event.method, event.path) == ("POST", "/toggle") else "STATUS"
        elif (event.method, event.path) == ("POST", "/unlock"):
            command, key = "UNLOCK", self._keys.take(event.seq)
        else:
            command = "STATUS"
        return {"event": event.seq, "board": board, "command": command, "key": key}

    def state(self, after: int) -> dict[str, Any]:
        return {
            "pair": self._pair,
            # Requests that asked a board to do something. Status reads are not counted.
            "reached": {board: self._reached[board] for board in BOARDS},
            "items": [item for item in self._items if item["event"] > after],
        }
