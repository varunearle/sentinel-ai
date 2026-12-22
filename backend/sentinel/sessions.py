"""Separate lab sessions, one per visitor.

Each lab owns its home, gateway, addresses and records. The visitor holds a
random token; the server keeps only its hash. All of this runs on one event loop
with no awaits inside, so a scan cannot interleave with another request.
"""

import hashlib
import random
import secrets
import time
from collections import Counter, deque
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

from .attacker import Attacker
from .checks import CheckResult, check_device
from .config import Settings
from .detection import Detector, Expectations
from .deception import Honeytoken
from .discovery import Found, discover, sweep_addresses
from .home import (
    DECOY_MACS,
    EXPECTED_OUTBOUND,
    EXPECTED_TRAFFIC,
    REGISTERED_MACS,
    SHARED_DEVICES,
    Home,
)
from .network import now_iso
from .store import Store

Clock = Callable[[], float]


class LabsFull(Exception):
    """No room for another lab right now."""


class RateLimiter:
    """Sliding one-minute window per key, held in memory."""

    WINDOW = 60.0

    def __init__(self, clock: Clock) -> None:
        self._clock = clock
        self._hits: dict[str, deque[float]] = {}

    def allow(self, key: str, limit: int) -> bool:
        now = self._clock()
        hits = self._hits.setdefault(key, deque())
        while hits and hits[0] <= now - self.WINDOW:
            hits.popleft()
        if len(hits) >= limit:
            return False
        hits.append(now)
        return True

    def forget_old(self) -> None:
        cutoff = self._clock() - self.WINDOW
        self._hits = {k: h for k, h in self._hits.items() if h and h[-1] > cutoff}


def expectations_for(home: Home) -> Expectations:
    """The owner's idea of normal traffic, turned into this lab's addresses."""
    return Expectations(
        pairs=frozenset(
            (home.ip(src), home.ip(dst)) for src, dsts in EXPECTED_TRAFFIC.items() for dst in dsts
        ),
        shared=frozenset(home.ip(key) for key in SHARED_DEVICES),
        outbound=frozenset((home.ip(key), ip) for key, ip in EXPECTED_OUTBOUND),
        decoys=frozenset(home.ip(k) for k, h in home.hosts.items() if h.mac in DECOY_MACS),
    )


class World:
    """Everything a reset replaces: the home, its watcher and the attacker."""

    def __init__(self) -> None:
        self.home = Home(random.SystemRandom())
        self.detector = Detector(expectations_for(self.home), self.home.honeytokens)
        self.home.gateway.on_event = self.detector.observe
        self.attacker = Attacker(self.home.link("attacker"))
        self.token_events: set[int] = set()  # events the token list links to


@dataclass
class Lab:
    id: str
    client: str
    created: float
    last_seen: float
    generation: int = 1
    scans: int = 0
    world: World = field(default_factory=World)

    @property
    def home(self) -> Home:
        return self.world.home


class LabManager:
    def __init__(self, settings: Settings, store: Store, clock: Clock = time.time) -> None:
        self._settings = settings
        self._store = store
        self._clock = clock
        self._labs: dict[str, Lab] = {}  # token hash -> lab

    def __len__(self) -> int:
        return len(self._labs)

    # Lifecycle

    def create(self, client: str) -> tuple[str, Lab]:
        self.remove_expired()
        if sum(lab.client == client for lab in self._labs.values()) >= self._settings.max_labs_per_client:
            raise LabsFull
        if len(self._labs) >= self._settings.max_labs:
            self._make_room(client)
        now = self._clock()
        token = secrets.token_urlsafe(32)
        lab = Lab(id=secrets.token_hex(8), client=client, created=now, last_seen=now)
        self._labs[_hash(token)] = lab
        return token, lab

    def get(self, token: str) -> Lab | None:
        lab = self._labs.get(_hash(token))
        if lab is None:
            return None
        if self._clock() >= self.expires_at(lab):
            self.delete(token)
            return None
        lab.last_seen = self._clock()
        return lab

    def delete(self, token: str) -> None:
        lab = self._labs.pop(_hash(token), None)
        if lab:
            self._store.delete_lab(lab.id)

    def reset(self, lab: Lab) -> None:
        """Start the same lab again with new addresses and no records."""
        self._store.delete_lab(lab.id)
        lab.world = World()
        lab.scans = 0
        lab.generation += 1

    def expires_at(self, lab: Lab) -> float:
        return min(
            lab.last_seen + self._settings.idle_seconds,
            lab.created + self._settings.max_age_seconds,
        )

    def remove_expired(self) -> None:
        now = self._clock()
        self._drop([k for k, lab in self._labs.items() if now >= self.expires_at(lab)])

    def _make_room(self, newcomer: str) -> None:
        """End an abandoned lab, or else one from an address holding far more."""
        key, lab = min(self._labs.items(), key=lambda item: item[1].last_seen)
        if self._clock() - lab.last_seen < self._settings.evictable_after_seconds:
            held = Counter(lab.client for lab in self._labs.values())
            heaviest, count = held.most_common(1)[0]
            if count <= held[newcomer] + 1:
                raise LabsFull
            key = min(
                (k for k, lab in self._labs.items() if lab.client == heaviest),
                key=lambda k: self._labs[k].last_seen,
            )
        self._drop([key])

    def _drop(self, keys: list[str]) -> None:
        for key in keys:
            self._store.delete_lab(self._labs.pop(key).id)

    # What a visitor can do

    def set_connected(self, lab: Lab, key: str, connected: bool) -> None:
        lab.home.set_connected(key, connected)

    def run_traffic(self) -> None:
        """One step of normal traffic in every lab that somebody has open."""
        now = self._clock()
        for lab in self._labs.values():
            if now - lab.last_seen <= self._settings.active_seconds:
                lab.home.run_next_routine()
                self._save_events(lab)

    def attack(self, lab: Lab, step: str) -> None:
        lab.home.set_connected("attacker", True)
        lab.world.attacker.run(step)
        self._save_events(lab)

    def run_scenario(self, lab: Lab, name: str) -> None:
        if name == "guest":
            lab.home.run_guest_visit()
        else:
            lab.home.run_unknown_upload()
        self._save_events(lab)

    def scan(self, lab: Lab) -> dict[str, Any]:
        gateway = lab.home.gateway
        link = gateway.scanner_link()
        started_at, started = now_iso(), time.perf_counter()

        found = discover(link, gateway.lease_hostname)
        results = [(device, check_device(link, device)) for device in found]

        duration_ms = round((time.perf_counter() - started) * 1000, 1)
        probes = self._save_events(lab)
        lab.scans += 1
        scan = {
            "number": lab.scans,
            "started_at": started_at,
            "duration_ms": duration_ms,
            "addresses_tried": len(sweep_addresses()),
            "devices_answered": len(found),
            "probes_sent": probes,
        }
        self._store.save_scan(lab.id, scan, self._merge(lab, started_at, results))
        return scan

    def _merge(
        self, lab: Lab, scanned_at: str, results: list[tuple[Found, list[CheckResult]]]
    ) -> list[dict[str, Any]]:
        """New results replace old ones. Devices that did not answer are kept."""
        before = {d["mac"]: d for d in self._store.devices(lab.id)}
        current = {
            device.mac: {
                **asdict(device),
                "registered": device.mac in REGISTERED_MACS,
                "decoy": device.mac in DECOY_MACS,
                "answered_last_scan": True,
                "first_seen": before.get(device.mac, {}).get("first_seen", scanned_at),
                "last_seen": scanned_at,
                "checks": [_check_row(c) for c in checks],
            }
            for device, checks in results
        }
        missing = {
            mac: {**device, "answered_last_scan": False}
            for mac, device in before.items()
            if mac not in current
        }
        return [*current.values(), *missing.values()]

    def _save_events(self, lab: Lab) -> int:
        events = lab.home.gateway.drain_events()
        detector = lab.world.detector
        if detector.update():
            self._store.save_incidents(lab.id, detector.reports())
        if changed := lab.home.honeytokens.take_changed():
            self._store.save_honeytokens(lab.id, [(t.sha256, _token_row(t)) for t in changed])
            lab.world.token_events = {
                seq for t in self._store.honeytokens(lab.id) for seq in (t["event"], *t["uses"])
            }
        cited = detector.cited_events() | lab.world.token_events
        self._store.add_events(lab.id, events, cited)
        return len(events)

    def event(self, lab: Lab, seq: int) -> dict[str, Any] | None:
        return self._store.event(lab.id, seq)

    def state(self, lab: Lab, after: int) -> dict[str, Any]:
        return {
            "generation": lab.generation,
            "expires_at": datetime.fromtimestamp(self.expires_at(lab), UTC).isoformat(
                timespec="seconds"
            ),
            "home": [
                {"key": h.key, "label": h.label, "connected": lab.home.is_connected(h.key)}
                for h in lab.home.hosts.values()
            ],
            "devices": self._store.devices(lab.id),
            "last_scan": self._store.last_scan(lab.id),
            "incidents": self._store.incidents(lab.id),
            "honeytokens": self._store.honeytokens(lab.id),
            "attacker": lab.world.attacker.state(),
            "events": self._store.events_after(lab.id, after),
        }


def _token_row(token: Honeytoken) -> dict[str, Any]:
    return {k: v for k, v in asdict(token).items() if k != "sha256"}


def _check_row(check: CheckResult) -> dict[str, Any]:
    return {
        **asdict(check.rule),
        "result": check.result,
        "evidence": check.evidence,
        "events": list(check.events),
    }


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
