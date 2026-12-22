"""Finds devices by probing, and says what each one looks like and why.

Input is a Link and nothing else about the home. Each address is pinged, live
hosts are tried on a short list of ports, and web services are asked to describe
themselves. Every conclusion keeps the event numbers it rests on.
"""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .network import HOST_OCTETS, SUBNET_PREFIX, Link, Reply, Request

PORTS_TO_TRY = (23, 80, 443, 8080, 8443)
MAX_TEXT = 60

# Names that give a device type away in a server header or a hostname.
SIGNATURES = {
    "labcam": "camera",
    "lablock": "lock",
    "labbulb": "bulb",
    "labspeaker": "speaker",
    "labhub": "hub",
    "phone": "phone",
}
KNOWN_TYPES = frozenset(SIGNATURES.values())


@dataclass(frozen=True)
class OpenService:
    port: int
    tls: bool
    events: tuple[int, ...]


@dataclass(frozen=True)
class Clue:
    """One reason to believe a device is of some type."""

    kind: str  # "description", "server" or "hostname"
    type: str
    text: str
    events: tuple[int, ...]


@dataclass(frozen=True)
class Found:
    ip: str
    mac: str
    hostname: str | None
    type: str
    confidence: str  # "high", "medium", "low" or "none"
    model: str | None
    firmware: str | None
    services: tuple[OpenService, ...]
    clues: tuple[Clue, ...]
    description_events: tuple[int, ...]


def sweep_addresses() -> list[str]:
    return [f"{SUBNET_PREFIX}{octet}" for octet in HOST_OCTETS]


def discover(link: Link, hostname_for: Callable[[str], str | None]) -> list[Found]:
    found = []
    for ip in sweep_addresses():
        ping = link.ping(ip)
        if ping.answered and ping.mac:
            found.append(_inspect(link, ip, ping, _clean(hostname_for(ping.mac))))
    return found


def _inspect(link: Link, ip: str, ping: Reply, hostname: str | None) -> Found:
    services = tuple(s for port in PORTS_TO_TRY if (s := _try_port(link, ip, port)))
    clues: list[Clue] = []
    model = firmware = None
    description_events: tuple[int, ...] = ()

    for service in services:
        reply = link.request(ip, service.port, Request("GET", "/info"), tls=service.tls)
        if reply.response is None:
            continue
        server = _clean(reply.response.server)
        if server and (kind := _match_signature(server)):
            clues.append(Clue("server", kind, f"Server header says {server}", (reply.seq,)))
        if reply.response.status != 200:
            continue
        info = reply.response.body
        model = model or _clean(info.get("model"))
        firmware = firmware or _clean(info.get("firmware"))
        description_events = (*description_events, reply.seq)
        if (claimed := _clean(info.get("type"))) in KNOWN_TYPES:
            clues.append(
                Clue("description", claimed, f"Device describes itself as a {claimed}", (reply.seq,))
            )

    if hostname and (kind := _match_signature(hostname)):
        clues.append(Clue("hostname", kind, f"Hostname is {hostname}", (ping.seq,)))

    device_type, confidence = judge(clues)
    return Found(
        ip=ip,
        mac=ping.mac or "",
        hostname=hostname,
        type=device_type,
        confidence=confidence,
        model=model,
        firmware=firmware,
        services=services,
        clues=tuple(clues),
        description_events=description_events,
    )


def _try_port(link: Link, ip: str, port: int) -> OpenService | None:
    """Try an encrypted connection first, then a plain one."""
    secure = link.connect(ip, port, tls=True)
    if secure.answered:
        return OpenService(port, True, (secure.seq,))
    if secure.outcome != "tls_failed":
        return None
    plain = link.connect(ip, port, tls=False)
    return OpenService(port, False, (secure.seq, plain.seq)) if plain.answered else None


def judge(clues: list[Clue]) -> tuple[str, str]:
    """Pick a type and say how sure we are.

    All clues come from the device itself, so even "high" means the clues agree,
    not that the identity is proven.
    """
    if not clues:
        return "unknown", "none"
    types = {c.type for c in clues}
    if len(types) > 1:
        return "unknown", "low"  # the clues contradict each other
    kinds = {c.kind for c in clues}
    if kinds == {"hostname"}:
        confidence = "low"
    else:
        confidence = "high" if len(kinds) == 3 else "medium"
    return clues[0].type, confidence


def _match_signature(text: str) -> str | None:
    lowered = text.lower()
    return next((kind for name, kind in SIGNATURES.items() if name in lowered), None)


def _clean(value: Any) -> str | None:
    """Device answers are untrusted: keep short printable text only."""
    if not isinstance(value, str):
        return None
    text = "".join(c for c in value if c.isprintable()).strip()
    return text[:MAX_TEXT] or None
