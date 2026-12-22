"""Turns gateway events into incidents with a score that can be checked by hand.

Everything one source does belongs to one incident. Each event supports only one
scored signal, so a login attempt on the decoy is not also counted as a failed
login and as unexpected traffic. Rules describe behaviour. They do not prove
that a device is compromised.

The weights are design choices from the project brief, not validated values.
"""

from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .deception import Honeytoken, Honeytokens
from .network import Event, is_inside

SCAN_ADDRESSES, SCAN_SECONDS = 10, 60
FAILED_LOGINS, FAILED_SECONDS = 5, 120
TOKEN_MINIMUM_SCORE = 80

EVENTS_KEPT_PER_KIND = 400
FIRST_EVENTS_KEPT = 100
EVENTS_CITED = 50
TIMELINE_START, TIMELINE_END = 15, 25


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    weight: int
    when: str


RULES = (
    Rule(
        "token_reuse",
        "Honeytoken reuse",
        0,
        f"A honeytoken was used. This sets the score to at least {TOKEN_MINIMUM_SCORE}.",
    ),
    Rule("decoy_contact", "Decoy contact", 25, "A login or file request reached the decoy."),
    Rule(
        "scanning",
        "Network scanning",
        15,
        f"{SCAN_ADDRESSES} or more addresses probed within {SCAN_SECONDS} seconds.",
    ),
    Rule(
        "failed_logins",
        "Repeated login failures",
        15,
        f"{FAILED_LOGINS} or more rejected logins within {FAILED_SECONDS} seconds.",
    ),
    Rule(
        "outbound",
        "Unusual outbound traffic",
        15,
        "A device contacted an internet server it does not normally use.",
    ),
    Rule(
        "unexpected",
        "Unexpected device-to-device traffic",
        10,
        "Two devices talked that normally do not.",
    ),
)

RESPONSES = ((TOKEN_MINIMUM_SCORE, "block"), (50, "divert"), (25, "alert"), (0, "monitor"))
BANDS = ((75, "critical"), (50, "high"), (25, "alert"), (0, "monitor"))


@dataclass(frozen=True)
class Expectations:
    """What normal looks like in this home, by address."""

    pairs: frozenset[tuple[str, str]]
    shared: frozenset[str]
    outbound: frozenset[tuple[str, str]]
    decoys: frozenset[str]

    def is_normal(self, event: Event) -> bool:
        if not is_inside(event.dst_ip):
            return (event.src_ip, event.dst_ip) in self.outbound
        return event.dst_ip in self.shared or (event.src_ip, event.dst_ip) in self.pairs


@dataclass(eq=False)
class Case:
    """All notable events from one source, or from sources sharing a token."""

    sources: list[str]
    number: int | None = None
    kinds: dict[str, list[Event]] = field(default_factory=lambda: defaultdict(list))
    totals: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    reached: set[str] = field(default_factory=set)  # thresholds stay reached

    def add(self, kind: str, event: Event) -> None:
        self.totals[kind] += 1
        self.kinds[kind].append(event)
        self._trim(kind)

    def absorb(self, other: "Case") -> None:
        for kind, events in other.kinds.items():
            self.kinds[kind] = sorted([*self.kinds[kind], *events], key=lambda e: e.seq)
            self.totals[kind] += other.totals[kind]
            self._trim(kind)
        self.reached |= other.reached
        self.sources.extend(other.sources)

    def _trim(self, kind: str) -> None:
        """Keep how it started and what is happening now."""
        extra = len(self.kinds[kind]) - EVENTS_KEPT_PER_KIND
        if extra > 0:
            del self.kinds[kind][FIRST_EVENTS_KEPT : FIRST_EVENTS_KEPT + extra]


@dataclass(frozen=True)
class Evidence:
    """What one address did after a given event, scored on its own."""

    score: int
    events: tuple[int, ...]
    token_event: Event | None  # the latest honeytoken use


def response_level(score: int) -> str:
    """The fixed response to a score."""
    return next(name for floor, name in RESPONSES if score >= floor)


class Detector:
    def __init__(self, normal: Expectations, tokens: Honeytokens) -> None:
        self._normal = normal
        self._tokens = tokens
        self._cases: dict[str, Case] = {}  # source address -> case
        self._changed: set[Case] = set()
        self._reports: dict[int, dict[str, Any]] = {}  # incident number -> report
        self._next_number = 1

    def observe(self, event: Event) -> bool:
        """Record an event. True when it is evidence of something."""
        kind = self._kind(event)
        if kind is None:
            return False
        case = self._cases.setdefault(event.src_ip, Case([event.src_ip]))
        token = self._tokens.find(event.token_sha256)
        if token:
            self._tokens.record_use(token, event.seq)
            case = self._join_token_owner(case, token)
        case.add(kind, event)
        self._changed.add(case)
        return True

    def _kind(self, event: Event) -> str | None:
        """The one thing this event is evidence of, most specific first."""
        if event.origin != "home":
            return None  # stamped by the gateway, so a device cannot claim it
        # Checked before anything else, also for diverted and blocked requests.
        if self._tokens.find(event.token_sha256):
            return "token_reuse"
        is_probe = event.protocol != "http" or event.path == "/info"
        if not is_inside(event.dst_ip):
            return None if self._normal.is_normal(event) else "outbound"
        if event.outcome != "answered" and not is_probe:
            # It never arrived, so nothing was contacted. Trying is still a probe.
            return None if self._normal.is_normal(event) else "scanning"
        if event.dst_ip in self._normal.decoys and not is_probe:
            return "decoy_contact"
        if event.auth == "rejected":
            return "failed_logins"
        if is_probe:
            return "scanning"
        return None if self._normal.is_normal(event) else "unexpected"

    def _join_token_owner(self, case: Case, token: Honeytoken) -> Case:
        """Link the device that uses a token to the one that took it."""
        owner = self._cases.get(token.source_ip)
        if owner is None or owner is case:
            return case
        numbers = [c.number for c in (owner, case) if c.number is not None]
        for number in numbers:
            self._reports.pop(number, None)
        owner.number = min(numbers, default=None)
        owner.absorb(case)
        for source in case.sources:
            self._cases[source] = owner
        self._changed.discard(case)
        return owner

    # Evidence for the policy engine

    def could_reach(self, ip: str, score: int) -> bool:
        """A quick upper limit, to skip the full count for harmless traffic."""
        case = self._cases.get(ip)
        if case is None:
            return False
        if case.kinds["token_reuse"]:
            return True
        seen = {k for k, events in case.kinds.items() if events} | {"unexpected"}
        return sum(r.weight for r in RULES if r.id in seen) >= score

    def evidence_for(self, ip: str, after: int) -> Evidence:
        """Score only what this address itself did, and only after event `after`.

        An incident can join two devices, but one never answers for the other.
        """
        found = Case([ip])
        if case := self._cases.get(ip):
            for kind, events in case.kinds.items():
                found.kinds[kind] = [e for e in events if e.src_ip == ip and e.seq > after]
        signals = self._signals(found)
        score, _, _ = _score(signals)
        tokens = signals.get("token_reuse", [])
        events = sorted({e.seq for part in signals.values() for e in part})
        return Evidence(
            score,
            tuple([*events[: EVENTS_CITED // 2], *events[EVENTS_CITED // 2 :][-EVENTS_CITED // 2 :]]),
            tokens[-1] if tokens else None,
        )

    # Reports

    def update(self) -> bool:
        """Bring the reports up to date. True when any of them changed."""
        changed, self._changed = self._changed, set()
        updated = False
        for case in sorted(changed, key=lambda c: c.sources[0]):
            signals = self._signals(case)
            if not signals:
                continue
            if case.number is None:
                case.number = self._next_number
                self._next_number += 1
            self._reports[case.number] = self._report(case, case.number, signals)
            updated = True
        return updated

    def reports(self) -> list[dict[str, Any]]:
        return [self._reports[n] for n in sorted(self._reports)]

    def cited_events(self) -> set[int]:
        return {
            seq
            for report in self._reports.values()
            for part in (*report["inputs"], *report["timeline"])
            for seq in part["events"]
        }

    def _signals(self, case: Case) -> dict[str, list[Event]]:
        """Which rules apply, and the events that belong to each."""
        kinds = case.kinds
        if _within(kinds["scanning"], lambda e: e.dst_ip, SCAN_ADDRESSES, SCAN_SECONDS):
            case.reached.add("scanning")
        if _within(kinds["failed_logins"], lambda e: e.seq, FAILED_LOGINS, FAILED_SECONDS):
            case.reached.add("failed_logins")

        signals = {k: kinds[k] for k in ("token_reuse", "decoy_contact", "outbound")}
        unexpected = list(kinds["unexpected"])
        for kind in ("scanning", "failed_logins"):
            if kind in case.reached:
                signals[kind] = kinds[kind]
            else:
                # Too few to be a pattern, but still odd between these devices.
                unexpected += [
                    e
                    for e in kinds[kind]
                    if e.protocol != "ping"
                    and e.outcome == "answered"
                    and not self._normal.is_normal(e)
                ]
        signals["unexpected"] = sorted(unexpected, key=lambda e: e.seq)
        return {k: events for k, events in signals.items() if events}

    def _report(self, case: Case, number: int, signals: dict[str, list[Event]]) -> dict[str, Any]:
        inputs = [_score_input(rule, signals.get(rule.id, []), case) for rule in RULES]
        score, added, minimum = _score(signals)
        events = sorted((e for part in signals.values() for e in part), key=lambda e: e.seq)
        timeline = self._timeline(signals)
        omitted = max(0, len(timeline) - TIMELINE_START - TIMELINE_END)
        if omitted:
            timeline = [*timeline[:TIMELINE_START], *timeline[-TIMELINE_END:]]
        return {
            "number": number,
            "title": next(r.title for r in RULES if r.id in signals),
            "sources": list(case.sources),
            "targets": sorted(
                {e.dst_ip for rule, part in signals.items() if rule != "scanning" for e in part}
            ),
            "opened_at": events[0].ts,
            "updated_at": events[-1].ts,
            "score": score,
            "added_points": added,
            "minimum_score": minimum,
            "severity": next(name for floor, name in BANDS if score >= floor),
            "inputs": inputs,
            "timeline": timeline,
            "timeline_omitted": omitted,
        }

    def _timeline(self, signals: dict[str, list[Event]]) -> list[dict[str, Any]]:
        """Neighbouring events of the same sort share one entry.

        Who answered is part of the sort, so a request the decoy answered never
        shares an entry with one the real device answered.
        """
        ordered = sorted(
            ((e, rule) for rule, events in signals.items() for e in events),
            key=lambda pair: pair[0].seq,
        )
        groups: list[tuple[tuple[Any, ...], list[Event]]] = []
        for event, rule in ordered:
            sort: tuple[Any, ...] = (rule, event.src_ip)
            if rule != "scanning":
                sort = (*sort, event.dst_ip, event.decision, event.diverted_to, event.outcome)
            if rule not in ("scanning", "failed_logins"):
                sort = (*sort, event.path, event.auth, event.token_sha256)
            if groups and groups[-1][0] == sort:
                groups[-1][1].append(event)
            else:
                groups.append((sort, [event]))
        return [self._entry(sort[0], events) for sort, events in groups]

    def _entry(self, rule: str, events: list[Event]) -> dict[str, Any]:
        first = events[0]
        decisions = {e.decision for e in events}
        return {
            "ts": first.ts,
            "rule": rule,
            "src_ip": first.src_ip,
            # Three separate facts: who was asked, what the gateway did, who answered.
            "dst_ip": None if rule == "scanning" else first.dst_ip,
            "decision": first.decision if len(decisions) == 1 else "mixed",
            "answered_by": None if rule == "scanning" else answered_by(first),
            "auth": first.auth if rule != "scanning" else "none",
            "text": self._describe(rule, events),
            "events": [e.seq for e in events[:EVENTS_CITED]],
            "event_count": len(events),
        }

    def _describe(self, rule: str, events: list[Event]) -> str:
        """What was tried and how it ended. The gateway's decision has the last word."""
        first = events[0]
        if rule == "scanning":
            return _describe_scan(events)
        token = self._tokens.find(first.token_sha256)
        taken = [str(t.number) for e in events if (t := self._tokens.issued_in(e.seq))]
        if first.decision == "allow":
            return _describe_direct(rule, events, token, taken)

        if token:
            tried = f"Sent honeytoken {token.number} to {first.path}"
        elif first.path == "/login":
            tried = "Login attempt" if len(events) == 1 else f"{len(events)} login attempts"
        else:
            tried = f"Request for {first.path}" if first.path else "Connection attempt"
        if first.decision == "block":
            return f"{tried}, blocked at the gateway"
        if first.outcome != "answered":
            return f"{tried}, diverted to the decoy camera, which did not answer"
        if taken:
            did = f"handed out honeytoken {', '.join(taken)}"
        elif first.auth == "rejected":
            did = "rejected it" if len(events) == 1 else "rejected them"
        elif first.path == "/login" and first.auth == "accepted":
            did = "accepted it"
        else:
            did = "answered instead"
        return f"{tried}, diverted to the decoy camera, which {did}"


def answered_by(event: Event) -> str | None:
    """The address that really answered, which is not always the one that was asked."""
    return (event.diverted_to or event.dst_ip) if event.outcome == "answered" else None


def _describe_scan(events: list[Event]) -> str:
    count = len({e.dst_ip for e in events})
    text = f"Probed {count} {'address' if count == 1 else 'addresses'}"
    blocked = sum(e.decision == "block" for e in events)
    diverted = sum(e.decision == "divert" for e in events)
    if blocked == len(events):
        return f"{text}, all blocked at the gateway"
    if blocked:
        text += f", {blocked} probes blocked at the gateway"
    if diverted:
        text += f", {diverted} {'probe' if diverted == 1 else 'probes'} diverted to the decoy camera"
    return text


def _describe_direct(
    rule: str, events: list[Event], token: Honeytoken | None, taken: list[str]
) -> str:
    """For requests the gateway let through to the device they asked for."""
    first = events[0]
    if rule == "failed_logins":
        return f"{len(events)} rejected login{'s' if len(events) > 1 else ''}"
    result = first.auth if first.auth != "none" else "no login result"
    if token:
        return f"Used honeytoken {token.number} on {first.path}, {result}"
    if taken:
        return f"Opened {first.path} and took honeytoken {', '.join(taken)}"
    if first.path == "/login":
        return f"Login {result}"
    if first.path is None:
        return "Connection attempt"
    return f"Requested {first.path}, {first.status or 'no answer'}"


def _score(signals: dict[str, list[Event]]) -> tuple[int, int, int]:
    """The score, the points added up, and the minimum a honeytoken sets."""
    added = sum(rule.weight for rule in RULES if rule.id in signals)
    minimum = TOKEN_MINIMUM_SCORE if "token_reuse" in signals else 0
    return min(max(added, minimum), 100), added, minimum


def _score_input(rule: Rule, events: list[Event], case: Case) -> dict[str, Any]:
    # Older events may have been dropped, and unexpected traffic borrows from other kinds.
    total = len(events) + case.totals[rule.id] - len(case.kinds[rule.id])
    return {
        "rule": rule.id,
        "title": rule.title,
        "when": rule.when,
        "weight": rule.weight,
        "seen": bool(events),
        "points": rule.weight if events else 0,
        "events": [e.seq for e in events[:EVENTS_CITED]],
        "event_count": total if events else 0,
    }


def _within(events: list[Event], key: Callable[[Event], Any], needed: int, seconds: float) -> bool:
    """Whether `needed` different keys appear inside any window of `seconds`."""
    window: deque[tuple[float, Any]] = deque()
    for event in events:
        now = datetime.fromisoformat(event.ts).timestamp()
        window.append((now, key(event)))
        while window[0][0] < now - seconds:
            window.popleft()
        if len(window) >= needed and len({k for _, k in window}) >= needed:
            return True
    return False
