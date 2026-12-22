"""Runs a case in a real lab world with simulated time.

The home, gateway, detector and policy engine are the ones the website uses.
Only the clock is replaced, so a slow attack does not take an hour to test.
"""

import random
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any
from unittest import mock

from sentinel import deception, defence, network, sessions
from sentinel.network import Host, Link, Request, Service

START = datetime(2026, 1, 5, 18, 0, tzinfo=UTC).timestamp()
ROUTINE_SECONDS = 30


class Device:
    """One device's way onto the network. It only learns what a real one would."""

    def __init__(self, stage: "Stage", name: str, link: Link) -> None:
        self._stage, self._link, self.name = stage, link, name

    @property
    def ip(self) -> str:
        return self._link.ip

    def ping(self, ip: str) -> bool:
        return self._link.ping(ip).answered

    def _send(self, target: str, request: Request) -> Mapping[str, Any] | None:
        host = self._stage.host(target)
        if host is None:
            return None
        service: Service = host.services[0]
        ip = target if target[0].isdigit() else self._stage.ip(target)
        reply = self._link.request(ip, service.port, request, tls=service.tls)
        return reply.response.body if reply.response else None

    def info(self, target: str) -> None:
        self._send(target, Request("GET", "/info"))

    def login(self, target: str, user: str, password: str) -> None:
        self._send(target, Request("POST", "/login", user, password))

    def get(self, target: str, path: str, login: tuple[str, str] = None) -> Mapping[str, Any] | None:
        return self._send(target, Request("GET", path, *(login or (None, None))))

    def post(self, target: str, path: str, login: tuple[str, str] = None) -> None:
        self._send(target, Request("POST", path, *(login or (None, None))))

    def unlock_with(self, token: str | None) -> None:
        self._send("lock", Request("POST", "/unlock", token=token))

    def outside(self, ip: str, path: str) -> None:
        self._link.request(ip, 443, Request("GET", path), tls=True)


class Stage:
    def __init__(self, seed: int) -> None:
        self.now = START
        self._rng = random.Random(seed)
        self._routine_at = START
        self.world = sessions.World(lambda: self.now)
        self.home = self.world.home
        self._extra: dict[str, Host] = {}

    def wait(self, seconds: float) -> None:
        """Time passes, and the home goes on with its normal traffic."""
        end = self.now + seconds
        while self._routine_at + ROUTINE_SECONDS <= end:
            self._routine_at += ROUTINE_SECONDS
            self.now = max(self.now, self._routine_at)
            self.home.run_next_routine()
        self.now = end

    def shuffled(self, items: list[str]) -> list[str]:
        return self._rng.sample(items, len(items))

    def device(self, key: str) -> Device:
        self.home.set_connected(key, True)
        return Device(self, key, self.home.link(key))

    def stranger(self, number: int) -> Device:
        """A device the owner has not registered."""
        host = Host(f"stranger{number}", f"Unknown device {number}", f"02:5e:00:00:01:{number:02x}", "device")
        return Device(self, host.key, self.home.gateway.connect_host(host))

    def unplug(self, key: str) -> None:
        self.home.set_connected(key, False)

    def ip(self, key: str) -> str:
        return self.home.ip(key)

    def host(self, target: str) -> Host | None:
        if target in self.home.hosts:
            return self.home.hosts[target]
        hosts = {self.home.ip(k): h for k, h in self.home.hosts.items() if h.services}
        return hosts.get(target)


@contextmanager
def staged(seed: int) -> Iterator[Stage]:
    """Addresses come from the seed and timestamps from the simulated clock."""
    clock = {"stage": None}

    def now_iso() -> str:
        stage = clock["stage"]
        return datetime.fromtimestamp(stage.now if stage else START, UTC).isoformat(timespec="microseconds")

    with (
        mock.patch.object(network, "now_iso", now_iso),
        mock.patch.object(defence, "now_iso", now_iso),
        mock.patch.object(deception, "now_iso", now_iso),
        mock.patch.object(sessions.random, "SystemRandom", lambda: random.Random(seed)),
    ):
        clock["stage"] = stage = Stage(seed)
        yield stage
