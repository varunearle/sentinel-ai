"""The policy engine: fixed rules that decide, enforce, check and undo.

It is a small state machine. Every action moves along TRANSITIONS and every
move is written to the audit log. The investigator has no reference to this
module, and nothing here reads its output to decide anything.

- The score of a source's own, still unhandled evidence sets the response.
- Unknown sources are handled at once. Household devices always wait for the owner.
- An action counts as confirmed only after a test request through the gateway.
- Ending an action marks the evidence so far as handled, so only new evidence
  can start another one.
"""

import secrets
import time
from collections.abc import Callable, Collection, Iterable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

from .detection import Detector, Evidence, response_level
from .network import Decision, Divert, Event, Gateway, Link, Passage, Request, now_iso

BLOCK_SECONDS = 15 * 60
RANK = {"monitor": 0, "alert": 1, "divert": 2, "block": 3}
MINIMUM_SCORE = {"divert": 50, "block": 80}
RECOMMENDATIONS = (*RANK, "request_approval")
CHECKS_KEPT = 6
MEASURED_WITH = "perf_counter_ns"

NEW, PENDING, UNCONFIRMED, ACTIVE = "new", "pending_approval", "unconfirmed", "active"
REJECTED, UNDONE, EXPIRED, REPLACED = "rejected", "undone", "expired", "replaced"
ENFORCED = (UNCONFIRMED, ACTIVE)

TRANSITIONS = {
    NEW: {PENDING, UNCONFIRMED},
    PENDING: {UNCONFIRMED, REJECTED, REPLACED},
    # In force, but no test request has confirmed it.
    UNCONFIRMED: {ACTIVE, UNDONE, EXPIRED, REPLACED},
    ACTIVE: {UNCONFIRMED, UNDONE, EXPIRED, REPLACED},
    # When a block ends, the diversion it replaced comes back.
    REPLACED: {UNCONFIRMED},
    REJECTED: set(),
    UNDONE: set(),
    EXPIRED: set(),
}


class NotFound(Exception):
    """No such action in this lab."""


class Conflict(Exception):
    """The action is not in a state that allows this."""


@dataclass(frozen=True)
class Source:
    """Who is acting, as far as a gateway can know.

    The address was handed out by the gateway to one hardware address. A source
    is a household device only when the owner registered that hardware address.
    Names a device gives itself are never used.
    """

    ip: str
    mac: str
    household: bool


@dataclass
class Action:
    id: str
    number: int
    kind: str  # "divert" or "block"
    source_ip: str
    source_mac: str
    household: bool
    score: int
    evidence: list[int]
    created_at: str
    status: str = NEW
    approved: bool = False
    enforced_at: str | None = None
    expires_at: str | None = None
    ended_at: str | None = None
    replaced: str | None = None  # id of the action this one took over from
    stopped: int = 0  # requests blocked or diverted, not counting test requests
    checks: list[dict[str, Any]] = field(default_factory=list)
    timing: dict[str, Any] | None = None


class Defence:
    def __init__(
        self,
        gateway: Gateway,
        detector: Detector,
        *,
        identify: Callable[[str], Source],
        camera_ip: str,
        decoy_ip: str,
        other_devices: Callable[[], list[tuple[str, int, bool]]],
        clock: Callable[[], float],
    ) -> None:
        self._gateway = gateway
        self._detector = detector
        self._identify = identify
        self._camera_ip = camera_ip
        self._decoy_ip = decoy_ip
        self._other_devices = other_devices
        self._clock = clock

        self._actions: dict[str, Action] = {}
        self._in_force: dict[str, str] = {}  # source address -> action id
        self._pending: dict[str, str] = {}  # source address -> action id
        self._ends: dict[str, float] = {}  # action id -> clock time
        self._handled: dict[str, int] = {}  # source address -> last handled event
        self._changed: set[str] = set()
        self._audit_number = 0
        self._new_audit: list[dict[str, Any]] = []

    # The gateway asks this before it delivers anything

    def decide(self, passage: Passage) -> Decision:
        if passage.origin == "scanner":
            return "allow"
        action = self._current(passage.src_ip)
        if action and self._is_due(action):
            self._expire(action)
            action = self._current(passage.src_ip)
        if action is None:
            return "allow"
        # Only requests to the real camera are diverted. A stolen token used on
        # the lock still arrives there, and the detector sees it either way.
        if action.kind == "divert" and passage.dst_ip != self._camera_ip:
            return "allow"
        if passage.origin == "home":
            action.stopped += 1
            self._changed.add(action.id)
        return Divert(self._decoy_ip) if action.kind == "divert" else "block"

    # Evidence comes in, one recorded event at a time

    def observe(self, event: Event) -> None:
        """Pass an event to the detector and respond at once when rules say so."""
        if not self._detector.observe(event):
            return
        ip = event.src_ip
        have = max((RANK[a.kind] for a in self._open(ip)), default=RANK["alert"])
        wanted = next((k for k in MINIMUM_SCORE if RANK[k] > have), None)
        if wanted is None or not self._detector.could_reach(ip, MINIMUM_SCORE[wanted]):
            return
        evidence = self._detector.evidence_for(ip, self._handled.get(ip, 0))
        kind = response_level(evidence.score)
        if RANK[kind] > have:
            self._respond(ip, kind, evidence)

    def _respond(self, ip: str, kind: str, evidence: Evidence) -> None:
        source = self._identify(ip)
        action = Action(
            id=secrets.token_hex(8),
            number=len(self._actions) + 1,
            kind=kind,
            source_ip=ip,
            source_mac=source.mac,
            household=source.household,
            score=evidence.score,
            evidence=list(evidence.events),
            created_at=now_iso(),
        )
        self._actions[action.id] = action
        if not source.household:
            why = f"Score {action.score} from an unknown source calls for {kind}."
            self._enforce(action, "policy", why, evidence.token_event)
            return
        if waiting := self._pending.get(ip):
            self._move(self._actions[waiting], REPLACED, "policy", "Stronger evidence arrived.")
        self._pending[ip] = action.id
        why = f"Score {action.score} calls for {kind}. A household device needs the owner's decision."
        self._move(action, PENDING, "policy", why, action.evidence)

    def _enforce(
        self, action: Action, actor: str, why: str, token_event: Event | None = None
    ) -> None:
        if action.household and not action.approved:
            raise RuntimeError("a household device must not be acted on without approval")
        # Read first, because the test request below arrives at the gateway too.
        arrived_seq, arrived_ns = self._gateway.arrival
        if before := self._current(action.source_ip):
            action.replaced = before.id
            self._move(before, REPLACED, actor, f"Action {action.number} took over.")
        if action.kind == "block":
            self._ends[action.id] = self._clock() + BLOCK_SECONDS
            action.expires_at = _iso(self._ends[action.id])
        self._in_force[action.source_ip] = action.id
        enforced_ns = time.perf_counter_ns()  # decide() uses the rule from here on
        action.enforced_at = now_iso()
        self._move(action, UNCONFIRMED, actor, why, action.evidence)
        confirmed = self._confirm(action)
        if action.kind != "block" or not confirmed or not token_event:
            return
        if token_event.seq == arrived_seq:
            confirmed_at, confirmed_ns = confirmed
            # Durations only. The UTC times are for the history, not for measuring.
            action.timing = {
                "clock": MEASURED_WITH,
                "token_event": token_event.seq,
                "token_used_at": token_event.ts,
                "enforced_at": action.enforced_at,
                "confirmed_at": confirmed_at,
                "enforced_ms": _to_ms(enforced_ns - arrived_ns),
                "confirmed_ms": _to_ms(confirmed_ns - arrived_ns),
            }

    # Checking with real requests

    def responses_to(self, sources: Collection[str]) -> list[dict[str, Any]]:
        """What was done about these devices, for a report. Plain facts, no way to act."""
        return [
            {
                "kind": a.kind,
                "status": a.status,
                "source_ip": a.source_ip,
                "enforced": a.enforced_at is not None,
                "approved": a.approved,
            }
            for a in self._actions.values()
            if a.source_ip in sources
        ]

    def _confirm(self, action: Action) -> tuple[str, int] | None:
        """Test an action in force. When it was confirmed, by both clocks, or None."""
        expected = "blocked" if action.kind == "block" else "diverted"
        check, finished_at = self._test(action, expected, (self._camera_ip, 80, False))
        passed = check["passed"]
        text = f"Test request {check['event']}: expected {expected}, got {check['actual']}."
        if check["actual"] == "diverted":
            text += " The decoy camera answered it, not the real camera."
        wanted = ACTIVE if passed else UNCONFIRMED
        if action.status == wanted:
            self._log("verifier", action, "checked", text, [check["event"]])
        else:
            self._move(action, wanted, "verifier", text, [check["event"]])
        return finished_at if passed else None

    def _confirm_release(self, action: Action) -> None:
        """After an action ends, test that the state before it is really back."""
        if restored := self._current(action.source_ip):
            self._confirm(restored)
        camera = (self._camera_ip, 80, False)
        # With a diversion back in force, only the other devices are reachable.
        targets = [*([] if restored else [camera]), *self._other_devices()]
        if not targets:
            self._log("verifier", action, "not tested", "No device is connected to test with.")
            return
        check, _ = self._test(action, "delivered", targets[0])
        text = f"Test request {check['event']}: expected delivered, got {check['actual']}."
        step = "release confirmed" if check["passed"] else "release not confirmed"
        self._log("verifier", action, step, text, [check["event"]])

    def _test(
        self, action: Action, expected: str, target: tuple[str, int, bool]
    ) -> tuple[dict[str, Any], tuple[str, int]]:
        """One harmless request with the source's address, through the same gateway."""
        ip, port, tls = target
        link = Link(self._gateway, action.source_ip, "verifier")
        reply = link.request(ip, port, Request("GET", "/info"), tls=tls)
        finished_at = (now_iso(), time.perf_counter_ns())
        event = self._gateway.just_recorded(reply.seq)
        actual = _what_happened(event)
        check = {
            "event": event.seq,
            "source_ip": event.src_ip,
            "destination_ip": event.dst_ip,
            "ts": event.ts,
            "expected": expected,
            "actual": actual,
            "passed": actual == expected,
        }
        action.checks = [*action.checks, check][-CHECKS_KEPT:]
        self._changed.add(action.id)
        return check, finished_at

    def devices_changed(self) -> None:
        """A diversion works only while the decoy answers, so test it again."""
        for action in [self._actions[i] for i in self._in_force.values()]:
            if action.kind == "divert":
                self._confirm(action)

    # Ending an action

    def expire_due(self) -> bool:
        """End what has run out. True when something ended."""
        due = [a for i in self._in_force.values() if self._is_due(a := self._actions[i])]
        for action in due:
            self._expire(action)
        return bool(due)

    def _expire(self, action: Action) -> None:
        self._end(action, EXPIRED, "system", "The 15 minutes are over.")

    def _end(self, action: Action, status: str, actor: str, why: str) -> None:
        ip = action.source_ip
        self._handled[ip] = self._gateway.last_seq
        del self._in_force[ip]
        self._ends.pop(action.id, None)
        action.ended_at = now_iso()
        self._move(action, status, actor, why)
        before = self._actions.get(action.replaced or "")
        if before:
            self._in_force[ip] = before.id
            self._move(before, UNCONFIRMED, actor, f"Back in force after action {action.number}.")
        self._confirm_release(action)

    # What the owner can do. Repeating a finished step changes nothing.

    def approve(self, action_id: str) -> None:
        action = self._find(action_id)
        if action.approved:
            return
        if action.status != PENDING:
            raise Conflict("This request is no longer waiting for a decision.")
        del self._pending[action.source_ip]
        action.approved = True
        self._enforce(action, "owner", "Approved by the owner.")

    def reject(self, action_id: str) -> None:
        action = self._find(action_id)
        if action.status == REJECTED:
            return
        if action.status != PENDING:
            raise Conflict("This request is no longer waiting for a decision.")
        del self._pending[action.source_ip]
        self._handled[action.source_ip] = self._gateway.last_seq
        action.ended_at = now_iso()
        self._move(action, REJECTED, "owner", "Rejected by the owner. Nothing was changed.")

    def undo(self, action_id: str) -> None:
        action = self._find(action_id)
        if action.status == UNDONE:
            return
        if action.status in ENFORCED and self._is_due(action):
            self._expire(action)
        if action.status not in ENFORCED:
            raise Conflict("This action is not in force, so there is nothing to undo.")
        self._end(action, UNDONE, "owner", "Undone by the owner.")
        # A request beside it rests on the same evidence, which is now dealt with.
        if waiting := self._pending.pop(action.source_ip, None):
            request = self._actions[waiting]
            request.ended_at = now_iso()
            self._move(request, REPLACED, "policy", "Its evidence was dealt with by the undo.")

    # Checking a recommendation. This never starts or stops anything.

    def review(self, source_ip: str, recommended: str) -> dict[str, Any]:
        """Compare a recommendation with what the rules allow right now."""
        current = self._current(source_ip)
        score = self._detector.evidence_for(source_ip, self._handled.get(source_ip, 0)).score
        allowed = current.kind if current else response_level(score)
        if source_ip in self._pending:
            allowed = "request_approval"
        # Asking was right, and the owner has already answered with a yes.
        answered = recommended == "request_approval" and current is not None and current.approved

        if recommended not in RECOMMENDATIONS:
            reason = "This is not one of the permitted actions."
        elif recommended == allowed:
            reason = "This matches what the fixed rules decided."
        elif answered:
            reason = "The owner was asked and approved it."
        elif recommended == "request_approval" and source_ip in self._handled:
            reason = f"The owner already decided about the earlier evidence. What is new allows {allowed}."
        elif recommended == "request_approval":
            reason = "Nothing about this source is waiting for the owner."
        elif allowed == "request_approval":
            reason = "Only the owner can decide about a household device."
        elif RANK[recommended] < RANK[allowed]:
            reason = f"A recommendation cannot weaken what the rules decided, which is {allowed}."
        elif source_ip in self._handled:
            reason = f"Earlier evidence was already dealt with. What is new allows {allowed}."
        else:
            reason = f"The score is {score}, which allows {allowed}."
        return {
            "source_ip": source_ip,
            "recommended": recommended,
            "policy": allowed,
            "accepted": recommended == allowed or answered,
            "reason": reason,
            "ts": now_iso(),
        }

    # Records

    def note(self, actor: str, step: str, text: str, events: Iterable[int] = ()) -> None:
        """An audit entry that belongs to no action."""
        self._write(actor, None, step, text, events)

    def take_changed(self) -> list[dict[str, Any]]:
        changed, self._changed = self._changed, set()
        return [asdict(self._actions[i]) for i in changed]

    def take_audit(self) -> list[dict[str, Any]]:
        entries, self._new_audit = self._new_audit, []
        return entries

    def policy_state(self) -> dict[str, tuple[str, str]]:
        """What is enforced on whom: address -> (kind, action id)."""
        return {ip: (self._actions[i].kind, i) for ip, i in self._in_force.items()}

    # Small helpers

    def _find(self, action_id: str) -> Action:
        if action_id not in self._actions:
            raise NotFound
        return self._actions[action_id]

    def _current(self, ip: str) -> Action | None:
        action_id = self._in_force.get(ip)
        return self._actions[action_id] if action_id else None

    def _open(self, ip: str) -> list[Action]:
        ids = (self._in_force.get(ip), self._pending.get(ip))
        return [self._actions[i] for i in ids if i]

    def _is_due(self, action: Action) -> bool:
        ends = self._ends.get(action.id)
        return ends is not None and self._clock() >= ends

    def _move(
        self, action: Action, status: str, actor: str, text: str, events: Iterable[int] = ()
    ) -> None:
        if status not in TRANSITIONS[action.status]:
            raise RuntimeError(f"an action cannot go from {action.status} to {status}")
        action.status = status
        self._changed.add(action.id)
        self._log(actor, action, status, text, events)

    def _log(
        self, actor: str, action: Action, step: str, text: str, events: Iterable[int] = ()
    ) -> None:
        self._write(actor, action, step, text, events)

    def _write(
        self, actor: str, action: Action | None, step: str, text: str, events: Iterable[int]
    ) -> None:
        self._audit_number += 1
        self._new_audit.append(
            {
                "number": self._audit_number,
                "ts": now_iso(),
                "actor": actor,
                "action": action.number if action else None,
                "kind": action.kind if action else None,
                "source_ip": action.source_ip if action else None,
                "step": step,
                "text": text,
                "events": list(events),
            }
        )


def _what_happened(event: Event) -> str:
    if event.decision == "block":
        return "blocked"
    if event.decision == "divert":
        return "diverted" if event.outcome == "answered" else "no answer from the decoy"
    return "delivered" if event.outcome == "answered" else "no answer"


def _iso(seconds: float) -> str:
    return datetime.fromtimestamp(seconds, UTC).isoformat(timespec="microseconds")


def _to_ms(nanoseconds: int) -> float:
    return nanoseconds / 1_000_000
