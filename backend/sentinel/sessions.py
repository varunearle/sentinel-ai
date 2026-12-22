"""Separate lab sessions, one per visitor.

Each lab owns its home, gateway, addresses and records. The visitor holds a
random token; the server keeps only its hash. All of this runs on one event loop
with no awaits inside, so a scan cannot interleave with another request.
"""

import hashlib
import logging
import random
import secrets
import time
from collections import Counter
from collections.abc import Callable, Collection
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from typing import Any

from .agent import CaseFile
from .attacker import Attacker
from .boards import BoardQueue
from .checks import FOUND, CheckResult, check_device
from .config import Settings
from .deception import Honeytoken
from .defence import Defence, Source
from .desk import Desk, Investigations
from .detection import Detector, Expectations
from .discovery import Found, discover, sweep_addresses
from .home import (
    DECOY_MACS,
    EXPECTED_OUTBOUND,
    EXPECTED_TRAFFIC,
    LOCK_LOGIN,
    REGISTERED_MACS,
    SHARED_DEVICES,
    Home,
)
from .network import LIVE_SOURCE_TYPE, Gateway, Link, Reply, Request, now_iso
from .store import Store

log = logging.getLogger("sentinel")
Clock = Callable[[], float]
DIVERTED_KEPT = 1000
# In live mode each device keeps its address, so the address on the other laptop
# still works after a reset or a restart.
LIVE_ADDRESS_SEED = 20


class LabsFull(Exception):
    """No room for another lab right now."""


def expectations_for(home: Home) -> Expectations:
    """The owner's idea of normal traffic, turned into this lab's addresses."""
    return Expectations(
        pairs=frozenset(
            (home.ip(src), home.ip(dst)) for src, dsts in EXPECTED_TRAFFIC.items() for dst in dsts
        ),
        shared=frozenset(home.ip(key) for key in SHARED_DEVICES),
        outbound=frozenset((home.ip(key), ip) for key, ip in EXPECTED_OUTBOUND),
        decoys=frozenset(home.ip(k) for k, h in home.hosts.items() if h.mac in DECOY_MACS),
        household=frozenset(home.ip(k) for k, h in home.hosts.items() if h.mac in REGISTERED_MACS),
    )


def identify(gateway: Gateway, ip: str) -> Source:
    """Household means the owner registered the hardware address behind this lease."""
    mac = gateway.hardware_address(ip) or "unknown"
    return Source(ip, mac, household=mac in REGISTERED_MACS)


class World:
    """Everything a reset replaces: the home, its watcher, the policy and the attacker."""

    def __init__(
        self, clock: Clock, *, automatic_defence: bool = True, live: bool = False
    ) -> None:
        rng = random.Random(LIVE_ADDRESS_SEED) if live else random.SystemRandom()
        self.home = home = Home(rng, live=live)
        self.normal = expectations_for(home)
        self.detector = Detector(self.normal, home.honeytokens)
        self.defence = Defence(
            home.gateway,
            self.detector,
            identify=lambda ip: identify(home.gateway, ip),
            camera_ip=home.ip("camera"),
            decoy_ip=home.ip("decoy_camera"),
            other_devices=home.reachable_besides_cameras,
            clock=clock,
        )
        home.gateway.on_event = self.detector.observe
        if automatic_defence:
            home.gateway.on_event = self.defence.observe
            home.gateway.policy = self.defence.decide
        self.attacker = Attacker(home.link("attacker"))
        self.boards = BoardQueue({key: home.ip(key) for key in home.hosts}, home.lock_keys, LOCK_LOGIN)
        self.investigations = Investigations()
        self.shown_events: set[int] = set()  # events that lists on the page link to
        # The latest device check: "not_run", "done", "partial" or "failed".
        self.device_check: dict[str, Any] = {"status": "not_run", "at": None, "problems": None}
        self.diverted: dict[int, str] = {}  # recent event -> who the gateway sent it to


@dataclass
class Lab:
    id: str
    client: str
    created: float
    last_seen: float
    world: World
    generation: int = 1
    scans: int = 0
    reset_at: str | None = None

    @property
    def home(self) -> Home:
        return self.world.home


class LabManager:
    def __init__(
        self,
        settings: Settings,
        store: Store,
        clock: Clock = time.time,
        desk: Desk | None = None,
    ) -> None:
        self._settings = settings
        self._desk = desk or Desk(settings, None, "AI is switched off", clock)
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
        lab = Lab(
            id=secrets.token_hex(8), client=client, created=now, last_seen=now, world=self._new_world()
        )
        self._labs[_hash(token)] = lab
        self.check_devices(lab)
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
            self._desk.forget(lab.world.investigations)
            self._store.delete_lab(lab.id)

    def reset(self, lab: Lab) -> None:
        """Start the same lab again with new addresses and no records."""
        self._desk.forget(lab.world.investigations)
        self._store.delete_lab(lab.id)
        lab.world = self._new_world()
        lab.scans = 0
        lab.generation += 1
        lab.reset_at = now_iso()
        self.check_devices(lab)

    def _new_world(self) -> World:
        return World(
            self._clock,
            automatic_defence=self._settings.automatic_defence,
            live=bool(self._settings.live_address),
        )

    def is_current(self, lab: Lab, world: World) -> bool:
        """Whether this lab still exists and was not reset since."""
        return lab.world is world and any(known is lab for known in self._labs.values())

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
            lab = self._labs.pop(key)
            self._desk.forget(lab.world.investigations)
            self._store.delete_lab(lab.id)

    # What a visitor can do

    def set_connected(self, lab: Lab, key: str, connected: bool) -> None:
        lab.home.set_connected(key, connected)
        if key == "decoy_camera" and self._settings.automatic_defence:
            lab.world.defence.devices_changed()
        self._save_events(lab)

    def forget_old(self) -> None:
        self._desk.forget_old()

    def run_traffic(self) -> None:
        """One step of normal traffic in every lab that somebody has open."""
        now = self._clock()
        for lab in self._labs.values():
            if now - lab.last_seen <= self._settings.active_seconds:
                lab.world.defence.expire_due()
                if self._settings.background_traffic:
                    lab.home.run_next_routine()
                self._save_events(lab)

    def carry_live(self, lab: Lab, key: str, dst_ip: str, request: Request) -> Reply:
        """One real request, sent through the gateway like any other."""
        home = lab.home
        if not home.is_connected(key):
            home.set_connected(key, True)
        service = home.service_at(dst_ip)
        port, tls = (service.port, service.tls) if service else (80, False)
        link = replace(home.link(key), source_type=LIVE_SOURCE_TYPE)
        try:
            return link.request(dst_ip, port, request, tls=tls)
        finally:
            self._save_events(lab)

    def attack(self, lab: Lab, step: str) -> None:
        lab.home.set_connected("attacker", True)
        lab.world.attacker.run(step)
        self._save_events(lab)

    def _transcript(self, lab: Lab) -> dict[str, Any]:
        """What the attacker saw. The gateway adds what the attacker could not know."""
        seen = lab.world.attacker.state(hide_tokens=self._settings.hide_tokens)
        log = [
            {
                **entry,
                "lines": [
                    {**line, "diverted_to": lab.world.diverted.get(line["event"])}
                    for line in entry["lines"]
                ],
            }
            for entry in seen["log"]
        ]
        return {**seen, "log": log}

    def run_scenario(self, lab: Lab, name: str) -> None:
        if name == "guest":
            lab.home.run_guest_visit()
        elif name == "phone":
            lab.home.run_phone_misuse()
        elif name == "door":
            lab.home.run_owner_opens_door()
        else:
            lab.home.run_unknown_upload()
        self._save_events(lab)

    # What the owner can decide. A failed request still saves what it changed,
    # because an action can run out at the moment somebody tries to undo it.

    def decide(self, lab: Lab, action_id: str, decision: str) -> None:
        defence = lab.world.defence
        step = {"approve": defence.approve, "reject": defence.reject, "undo": defence.undo}[decision]
        try:
            step(action_id)
        finally:
            # A rejection makes no event, but the reports still have to follow it.
            self._save_events(lab, decided=True)

    def investigate(self, lab: Lab, incident: int) -> bool:
        found = self._desk.ask_again(_Bench(self, lab, lab.world), incident)
        self._save_defence(lab)
        return found

    def check_devices(self, lab: Lab) -> None:
        """Scan and check the home. Runs once for every new or reset home.

        A check that breaks must not stop the lab, and must never look like a
        clean result.
        """
        started_at = now_iso()
        try:
            self.scan(lab)
        except Exception:
            log.exception("device check failed")
            self._save_events(lab)
            lab.world.device_check = {"status": "failed", "at": started_at, "problems": None}
            return
        devices = [d for d in self._store.devices(lab.id) if d["answered_last_scan"]]
        broken = any(d["check_failed"] for d in devices)
        lab.world.device_check = {
            "status": "partial" if broken else "done",
            "at": started_at,
            # The decoy is weak on purpose, so its problems are not the owner's.
            "problems": sum(
                c["result"] == FOUND for d in devices if not d["decoy"] for c in d["checks"]
            ),
        }

    def scan(self, lab: Lab) -> dict[str, Any]:
        gateway = lab.home.gateway
        link = gateway.scanner_link()
        started_at, started = now_iso(), time.perf_counter()

        found = discover(link, gateway.lease_hostname)
        results = [(device, _check_or_none(link, device)) for device in found]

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
        self, lab: Lab, scanned_at: str, results: list[tuple[Found, list[CheckResult] | None]]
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
                "checks": [_check_row(c) for c in checks or ()],
                "check_failed": checks is None,
            }
            for device, checks in results
        }
        missing = {
            mac: {**device, "answered_last_scan": False}
            for mac, device in before.items()
            if mac not in current
        }
        return [*current.values(), *missing.values()]

    def _save_events(self, lab: Lab, *, decided: bool = False) -> int:
        events = lab.home.gateway.drain_events()
        detector = lab.world.detector
        diverted = {e.seq: e.diverted_to for e in events if e.diverted_to}
        if diverted:
            kept = [*lab.world.diverted.items(), *diverted.items()][-DIVERTED_KEPT:]
            lab.world.diverted = dict(kept)
        noticed = detector.update()
        if noticed:
            self._store.save_incidents(lab.id, detector.reports())
        changed = lab.home.honeytokens.take_changed()
        if changed:
            self._store.save_honeytokens(lab.id, [(t.sha256, _token_row(t)) for t in changed])
        self._save_defence(lab, lists_changed=bool(changed))
        cited = detector.cited_events() | lab.world.shown_events
        self._store.add_events(lab.id, events, cited)
        if events or decided:
            # Last, so an investigator can only read what is already stored.
            self._desk.refresh(_Bench(self, lab, lab.world))
            self._save_defence(lab, lists_changed=noticed)
        try:
            # Last and on its own: the boards only hear what was already recorded,
            # and a fault in them must not disturb anything above.
            lab.world.boards.collect(events)
        except Exception:
            log.exception("the board queue failed")
        return len(events)

    def _save_defence(self, lab: Lab, *, lists_changed: bool = True) -> None:
        defence = lab.world.defence
        actions, audit = defence.take_changed(), defence.take_audit()
        self._store.save_actions(lab.id, actions)
        self._store.add_audit(lab.id, audit)
        if not (actions or audit or lists_changed):
            return
        lab.world.shown_events = {
            seq
            for t in self._store.honeytokens(lab.id)
            for seq in (t["event"], *t["uses"])
        } | {
            seq
            for a in self._store.actions(lab.id)
            for seq in (*a["evidence"], *(c["event"] for c in a["checks"]))
        } | {
            seq
            for r in lab.world.investigations.reports.values()
            for part in (r["steps"], r["summary"], r["timeline"], r["affected_devices"], r["uncertain"])
            for claim in part
            for seq in claim["events"]
        }

    def event(self, lab: Lab, seq: int) -> dict[str, Any] | None:
        return self._store.event(lab.id, seq)

    def audit(self, lab: Lab) -> list[dict[str, Any]]:
        return self._store.audit(lab.id, limit=None)

    def state(self, lab: Lab, after: int) -> dict[str, Any]:
        if lab.world.defence.expire_due():
            self._save_events(lab)
        running = lab.world.investigations.running
        return {
            "generation": lab.generation,
            "reset_at": lab.reset_at,
            "expires_at": datetime.fromtimestamp(self.expires_at(lab), UTC).isoformat(
                timespec="seconds"
            ),
            "home": [
                {
                    "key": h.key,
                    "label": h.label,
                    "ip": lab.home.ip(h.key),
                    "connected": lab.home.is_connected(h.key),
                }
                for h in lab.home.hosts.values()
            ],
            "devices": self._store.devices(lab.id),
            "last_scan": self._store.last_scan(lab.id),
            "device_check": lab.world.device_check,
            "incidents": self._store.incidents(lab.id),
            "honeytokens": self._store.honeytokens(lab.id),
            "actions": self._store.actions(lab.id),
            "audit": self._store.audit(lab.id),
            "agent": self._desk.describe(),
            "investigations": [
                {**{k: v for k, v in r.items() if k != "question"}, "ai_running": n in running}
                for n, r in sorted(lab.world.investigations.reports.items())
            ],
            "attacker": self._transcript(lab),
            "events": self._store.events_after(lab.id, after),
            "boards": _boards_or_none(lab, after),
        }


@dataclass(frozen=True)
class _Bench:
    """One lab as the investigation desk sees it, tied to the world it started in."""

    manager: LabManager
    lab: Lab
    world: World

    @property
    def lab_id(self) -> str:
        return self.lab.id

    @property
    def client(self) -> str:
        return self.lab.client

    @property
    def investigations(self) -> Investigations:
        return self.world.investigations

    @property
    def defence(self) -> Defence:
        return self.world.defence

    def incidents(self) -> list[dict[str, Any]]:
        return self.world.detector.reports()

    def is_current(self) -> bool:
        return self.manager.is_current(self.lab, self.world)

    def stored(self, events: Collection[int]) -> set[int]:
        return self.manager._store.existing_events(self.lab.id, events)

    def save(self) -> None:
        self.manager._save_defence(self.lab)

    def case_file(self, incident: dict[str, Any]) -> CaseFile:
        """Copy this incident's evidence out of storage."""
        store, world = self.manager._store, self.world
        sources, targets = incident["sources"], incident["targets"]
        tokens = [t for t in store.honeytokens(self.lab.id) if t["source_ip"] in sources]
        scanned = {d["ip"]: d for d in store.devices(self.lab.id)}
        wanted = {s for i in incident["inputs"] for s in i["events"]}
        wanted |= {s for part in incident["timeline"] for s in part["events"]}
        wanted |= {s for t in tokens for s in (t["event"], *t["uses"])}
        wanted |= {
            s for ip in targets if ip in scanned for c in scanned[ip]["checks"] for s in c["events"]
        }
        return CaseFile(
            incident=incident,
            events=store.case_events(self.lab.id, sources, wanted),
            devices={ip: self._device(ip, scanned.get(ip)) for ip in (*sources, *targets)},
            tokens=tuple(tokens),
            sources=tuple(
                {
                    "ip": ip,
                    "household": identify(world.home.gateway, ip).household,
                    "score": world.detector.evidence_for(ip, 0).score,
                }
                for ip in sources
            ),
            defence=tuple(world.defence.responses_to(sources)),
        )

    def _check_status(self, scanned: dict[str, Any] | None) -> str:
        if scanned and scanned["answered_last_scan"]:
            return "failed" if scanned["check_failed"] else "done"
        overall = self.world.device_check["status"]
        return overall if overall in ("failed", "not_run") else "no_answer"

    def _device(self, ip: str, scanned: dict[str, Any] | None) -> dict[str, Any]:
        gateway = self.world.home.gateway
        source = identify(gateway, ip)
        found = scanned or {}
        return {
            "ip": ip,
            "mac": source.mac,
            "name_it_gave": gateway.lease_hostname(source.mac),
            "registered": source.household,
            "decoy": ip in self.world.normal.decoys,
            "check": self._check_status(scanned),
            "type": found.get("type"),
            "model": found.get("model"),
            "checks": found.get("checks", []),
        }


def _check_or_none(link: Link, device: Found) -> list[CheckResult] | None:
    """One device that breaks its check must not hide the results of the others."""
    try:
        return check_device(link, device)
    except Exception:
        log.exception("the check of one device failed")
        return None


def _boards_or_none(lab: Lab, after: int) -> dict[str, Any] | None:
    """Without the boards, everything else on the page still works."""
    try:
        return lab.world.boards.state(after)
    except Exception:
        log.exception("the board queue failed")
        return None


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
