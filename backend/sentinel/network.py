"""The simulated home network.

Hosts never hold a reference to each other. A host only gets a Link, and every
Link method goes through Gateway._carry, so nothing can reach a device without
being recorded there. The gateway stamps the source address from the Link, so a
sender cannot claim to be someone else.
"""

import hashlib
import random
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any

SUBNET_PREFIX = "10.20.0."
GATEWAY_IP = f"{SUBNET_PREFIX}1"
# A /26 network: usable host addresses .2 to .62 once the gateway takes .1.
HOST_OCTETS = range(2, 63)

SOURCE_TYPE = "controlled_simulation"
LIVE_SOURCE_TYPE = "live_lan"  # a request that came in over a real network


@dataclass(frozen=True)
class Request:
    method: str
    path: str = "/"
    username: str | None = None
    password: str | None = field(default=None, repr=False)
    token: str | None = field(default=None, repr=False)
    # Stamped by the gateway on delivery. Whatever a sender puts here is replaced.
    source_ip: str | None = None
    event_seq: int | None = None


@dataclass(frozen=True)
class Response:
    status: int
    body: Mapping[str, Any] = field(default_factory=dict)
    server: str | None = None


@dataclass(frozen=True)
class Service:
    port: int
    tls: bool
    handler: Callable[[Request], Response]


@dataclass(frozen=True)
class Host:
    key: str
    label: str
    mac: str
    hostname: str
    services: tuple[Service, ...] = ()

    def service_on(self, port: int) -> Service | None:
        return next((s for s in self.services if s.port == port), None)


@dataclass(frozen=True)
class Event:
    seq: int
    ts: str
    # "home" for device traffic, "scanner" for SENTINEL's own scans, "verifier" for
    # its test requests, which use the address of the source they are testing.
    origin: str
    src_ip: str
    dst_ip: str
    protocol: str  # "ping", "connect" or "http"
    port: int | None
    tls: bool | None
    method: str | None
    path: str | None
    username: str | None
    auth: str  # "none", "accepted" or "rejected"
    outcome: str  # "answered", "timeout", "closed", "tls_failed" or "blocked"
    status: int | None
    token_sha256: str | None = None  # fingerprint only, never the token itself
    decision: str = "allow"  # "allow", "divert" or "block"
    diverted_to: str | None = None
    source_type: str = SOURCE_TYPE


@dataclass(frozen=True)
class Reply:
    outcome: str
    seq: int
    mac: str | None = None
    response: Response | None = None

    @property
    def answered(self) -> bool:
        return self.outcome == "answered"


@dataclass(frozen=True)
class Passage:
    """What a policy may look at before a request is delivered."""

    origin: str
    src_ip: str
    dst_ip: str
    protocol: str
    port: int | None
    method: str | None
    path: str | None


@dataclass(frozen=True)
class Divert:
    """Let another host answer. The sender is not told."""

    to: str


# A policy sees every request before delivery. It returns "allow", "block" or a
# Divert. Anything else is an error, so a mistake never lets a request through.
Decision = str | Divert
Policy = Callable[[Passage], Decision]


def allow_everything(_passage: Passage) -> Decision:
    return "allow"


def fingerprint(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def is_inside(ip: str) -> bool:
    return ip.startswith(SUBNET_PREFIX)


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


def _auth_result(request: Request | None, response: Response | None) -> str:
    if request is None or response is None:
        return "none"
    if request.username is None and request.token is None:
        return "none"
    if response.status == 401:
        return "rejected"
    return "accepted" if response.status < 300 else "none"


class Gateway:
    def __init__(self, rng: random.Random) -> None:
        self._rng = rng
        self._hosts: dict[str, Host] = {}
        self._leases: dict[str, str] = {}  # mac -> ip, kept when a host leaves
        self._outside: dict[str, Host] = {}  # stand-ins for internet servers
        self._pending: list[Event] = []
        self._seq = 0
        self.policy: Policy = allow_everything
        self.on_event: Callable[[Event], None] = lambda _event: None
        # The newest event and when its request came in, by a clock that never jumps.
        # Only good for differences inside this process, so it is never stored.
        self.arrival: tuple[int, int] = (0, 0)

    # Membership

    def connect_host(self, host: Host) -> "Link":
        ip = self._leases.get(host.mac) or self._free_address()
        self._leases[host.mac] = ip
        self._hosts[ip] = host
        return Link(self, ip, "home")

    def disconnect_host(self, mac: str) -> None:
        self._hosts = {ip: h for ip, h in self._hosts.items() if h.mac != mac}

    def add_outside_server(self, ip: str, host: Host) -> None:
        """A pretend internet server. Nothing ever leaves the simulation."""
        self._outside[ip] = host

    def scanner_link(self) -> "Link":
        return Link(self, GATEWAY_IP, "scanner")

    def lease_hostname(self, mac: str) -> str | None:
        """The name a device gave when it asked for an address. Unverified."""
        return next((h.hostname for h in self._hosts.values() if h.mac == mac), None)

    def _free_address(self) -> str:
        used = set(self._leases.values())
        free = [ip for o in HOST_OCTETS if (ip := f"{SUBNET_PREFIX}{o}") not in used]
        if not free:
            raise RuntimeError("the simulated subnet has no free address")
        return self._rng.choice(free)

    def hardware_address(self, ip: str) -> str | None:
        """Which hardware the gateway gave this address to."""
        return next((mac for mac, leased in self._leases.items() if leased == ip), None)

    # Traffic

    @property
    def last_seq(self) -> int:
        return self._seq

    def just_recorded(self, seq: int) -> Event:
        """An event that has not been handed over for storage yet."""
        return next(e for e in reversed(self._pending) if e.seq == seq)

    def _carry(
        self,
        link: "Link",
        dst_ip: str,
        protocol: str,
        port: int | None = None,
        tls: bool | None = None,
        request: Request | None = None,
    ) -> Reply:
        """The single path between any two hosts."""
        arrived_ns = time.perf_counter_ns()
        decision = self.policy(
            Passage(
                origin=link.origin,
                src_ip=link.ip,
                dst_ip=dst_ip,
                protocol=protocol,
                port=port,
                method=request.method if request else None,
                path=request.path if request else None,
            )
        )
        # Kept here because recording this event can trigger test requests.
        self._seq += 1
        seq = self._seq
        if request:
            request = replace(request, source_ip=link.ip, event_seq=seq)
        diverted_to = decision.to if isinstance(decision, Divert) else None
        if decision == "block":
            outcome, mac, response = "blocked", None, None
        elif diverted_to:
            outcome, mac, response = self._deliver(link, diverted_to, port, tls, request)
            # The sender must see the hardware address it expects.
            mac = self.hardware_address(dst_ip) if mac else None
        elif decision == "allow":
            outcome, mac, response = self._deliver(link, dst_ip, port, tls, request)
        else:
            raise ValueError(f"unknown policy decision: {decision}")
        event = Event(
            seq=seq,
            ts=now_iso(),
            origin=link.origin,
            src_ip=link.ip,
            dst_ip=dst_ip,
            protocol=protocol,
            port=port,
            tls=tls,
            method=request.method if request else None,
            path=request.path if request else None,
            username=request.username if request else None,
            auth=_auth_result(request, response),
            outcome=outcome,
            status=response.status if response else None,
            token_sha256=fingerprint(request.token) if request and request.token else None,
            decision="divert" if diverted_to else str(decision),
            diverted_to=diverted_to,
            source_type=link.source_type,
        )
        self._pending.append(event)
        self.arrival = (seq, arrived_ns)
        self.on_event(event)
        # A blocked sender only notices that nothing answers.
        return Reply("timeout" if outcome == "blocked" else outcome, seq, mac, response)

    def _deliver(
        self,
        link: "Link",
        dst_ip: str,
        port: int | None,
        tls: bool | None,
        request: Request | None,
    ) -> tuple[str, str | None, Response | None]:
        sender_online = link.origin != "home" or link.ip in self._hosts
        host = (self._hosts.get(dst_ip) or self._outside.get(dst_ip)) if sender_online else None
        if host is None:
            return "timeout", None, None
        if port is None:
            return "answered", host.mac, None
        service = host.service_on(port)
        if service is None:
            return "closed", host.mac, None
        if bool(tls) != service.tls:
            return "tls_failed", host.mac, None
        response = service.handler(request) if request else None
        return "answered", host.mac, response

    def drain_events(self) -> list[Event]:
        """Hand over events recorded since the last call, for storage."""
        events, self._pending = self._pending, []
        return events


@dataclass(frozen=True)
class Link:
    """A host's network cable: the only way it can talk to anything."""

    _gateway: Gateway
    ip: str
    origin: str
    source_type: str = SOURCE_TYPE

    def ping(self, ip: str) -> Reply:
        return self._gateway._carry(self, ip, "ping")

    def connect(self, ip: str, port: int, *, tls: bool) -> Reply:
        return self._gateway._carry(self, ip, "connect", port, tls)

    def request(self, ip: str, port: int, request: Request, *, tls: bool) -> Reply:
        return self._gateway._carry(self, ip, "http", port, tls, request)
