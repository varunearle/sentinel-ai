"""What an investigator may see, what it must return, and the rule-based one.

An investigator gets a CaseFile, which is a fixed copy of one incident's
evidence. It has no link to the network, the policy engine or the owner's
buttons, so whatever it is talked into, it can only write a report. The report
is then checked here before anybody sees it.
"""

import unicodedata
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, field
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .defence import RECOMMENDATIONS
from .detection import PROBE_RULES, response_level
from .facts import Facts

MAX_TEXT = 120  # longest piece of recorded text an investigator is shown
MAX_EVENTS_LISTED = 40
MAX_CITED = 12


# Said instead of a result when a device has none. None of these means "no problems".
NOT_CHECKED = {
    "no_answer": "{ip} did not answer the last device check, so its problems are unknown.",
    "failed": "The device check of {ip} did not finish, so its problems are unknown.",
    "not_run": "No device check has run yet, so the problems of {ip} are unknown.",
}


class ReportRejected(Exception):
    """The report broke a rule. The message is safe to show."""


@dataclass(frozen=True)
class CaseFile:
    """A copy of the evidence. Nothing in it can change the lab."""

    incident: Mapping[str, Any]
    events: Mapping[int, Mapping[str, Any]]
    devices: Mapping[str, Mapping[str, Any]]  # by address
    tokens: tuple[Mapping[str, Any], ...]
    sources: tuple[Mapping[str, Any], ...]  # ip, household, score
    defence: tuple[Mapping[str, Any], ...] = ()  # what the policy engine did about them


@dataclass(frozen=True)
class Finding:
    """What one tool call returned."""

    text: str
    data: Any
    events: tuple[int, ...] = ()


@dataclass
class Notebook:
    """The steps an investigator took, in order, for the page to show."""

    steps: list[dict[str, Any]] = field(default_factory=list)

    def add(self, phase: str, text: str, events: Collection[int] = (), tool: str | None = None) -> None:
        self.steps.append(
            {"phase": phase, "tool": tool, "text": text, "events": list(events)[:MAX_CITED]}
        )


# Tools. All of them only read the case file.


def clean(value: Any) -> Any:
    """Recorded text is written by strangers. Strip control characters and cut it."""
    if isinstance(value, str):
        printable = "".join(c for c in value if unicodedata.category(c)[0] != "C")
        return printable[:MAX_TEXT]
    if isinstance(value, Mapping):
        return {k: clean(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [clean(v) for v in value]
    return value


def list_events(case: CaseFile, ip: str) -> Finding:
    """Recorded requests from or to one address, oldest first."""
    rows = [e for e in case.events.values() if ip in _addresses(e)]
    shown = rows if len(rows) <= MAX_EVENTS_LISTED else [*rows[:10], *rows[-MAX_EVENTS_LISTED + 10 :]]
    hidden = ("token_sha256", "source_type")
    data = [{k: v for k, v in e.items() if k not in hidden and v is not None} for e in shown]
    text = f"{len(rows)} recorded events involve {ip}."
    return Finding(text, {"total": len(rows), "events": data}, tuple(e["seq"] for e in shown))


def get_device(case: CaseFile, ip: str) -> Finding:
    """Who has an address, and whether the owner registered it."""
    device = case.devices.get(ip)
    if device is None:
        return Finding(f"Nothing is known about {ip}.", {"ip": ip, "known": False})
    kind = "a household device" if device["registered"] else "not registered by the owner"
    if device["decoy"]:
        kind = "the decoy"
    data = {k: v for k, v in device.items() if k != "checks"}
    return Finding(f"{ip} is {kind}.", data)


def list_vulnerabilities(case: CaseFile, ip: str) -> Finding:
    """Problems the last device check found on a device."""
    device = case.devices.get(ip)
    status = device["check"] if device else "no_answer"
    if device is None or status != "done":
        return Finding(NOT_CHECKED[status].format(ip=ip), {"ip": ip, "check": status, "found": None})
    found = [
        {k: c[k] for k in ("title", "severity", "evidence", "events") if k in c}
        for c in device["checks"]
        if c["result"] == "found"
    ]
    names = ", ".join(c["title"] for c in found) or "no problems"
    events = tuple(s for c in found for s in c.get("events", []) if s in case.events)
    return Finding(
        f"The last device check of {ip} found: {names}.", {"check": status, "found": found}, events
    )


def token_history(case: CaseFile, _ip: str = "") -> Finding:
    """Honeytokens taken or used by the devices in this incident."""
    used = [t for t in case.tokens if t["uses"]]
    data = [
        {
            "number": t["number"],
            "taken_by": t["source_ip"],
            "taken_in_event": t["event"],
            "used_in_events": t["uses"][:MAX_CITED],
        }
        for t in case.tokens
    ]
    events = tuple(s for t in (used or case.tokens) for s in (t["event"], *t["uses"][:3]))
    text = f"{len(case.tokens)} honeytokens taken, {len(used)} of them used."
    return Finding(text, data, tuple(s for s in events if s in case.events))


Tool = Callable[[CaseFile, str], Finding]
TOOLS: dict[str, tuple[Tool, bool]] = {  # name -> (function, needs an address)
    "list_events": (list_events, True),
    "get_device": (get_device, True),
    "list_vulnerabilities": (list_vulnerabilities, True),
    "token_history": (token_history, False),
}


def use_tool(case: CaseFile, notebook: Notebook, name: str, ip: str = "") -> Finding:
    """Run one read-only tool and note it. Unknown names and addresses are refused."""
    if name not in TOOLS:
        raise KeyError("There is no such tool.")
    tool, needs_ip = TOOLS[name]
    if needs_ip and ip not in known_addresses(case):
        raise KeyError("That address is not part of this incident.")
    finding = tool(case, ip)
    finding = Finding(finding.text, clean(finding.data), finding.events)
    notebook.add("investigate", finding.text, finding.events, name)
    return finding


def known_addresses(case: CaseFile) -> set[str]:
    """Who took part. The scanner's own address is no party to an incident."""
    seen = [e for e in case.events.values() if e["origin"] != "scanner"]
    return {ip for e in seen for ip in _addresses(e)} | set(case.devices)


def _addresses(event: Mapping[str, Any]) -> set[str]:
    """Who sent it, who was asked, and who answered when the gateway diverted it."""
    return {ip for ip in (event["src_ip"], event["dst_ip"], event["diverted_to"]) if ip}


# The report


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


Text = Annotated[str, Field(min_length=1, max_length=500)]
# A scan alone is more than 60 events. Each cited event is checked, however many there are.
Cited = Annotated[list[int], Field(min_length=1, max_length=200)]


class Claim(_Strict):
    text: Text
    events: Cited


class AffectedDevice(_Strict):
    ip: Annotated[str, Field(max_length=45)]
    text: Text
    events: Cited


class Report(_Strict):
    summary: Annotated[list[Claim], Field(min_length=1, max_length=6)]
    timeline: Annotated[list[Claim], Field(min_length=1, max_length=14)]
    affected_devices: Annotated[list[AffectedDevice], Field(max_length=12)]
    confidence: Literal["low", "medium", "high"]
    uncertain: Annotated[list[Claim], Field(min_length=1, max_length=6)]
    recommended_action: str
    target_ip: str


def check_report(raw: Any, case: CaseFile, stored: Collection[int]) -> dict[str, Any]:
    """Return the report ready to show, or reject it as a whole.

    `stored` holds the cited events that exist in this lab right now. An event
    must also be part of this case: a number that happens to exist elsewhere in
    the lab is no evidence for this incident.
    """
    try:
        report = Report.model_validate(raw)
    except ValidationError:
        raise ReportRejected("it did not have the required form") from None
    if report.recommended_action not in RECOMMENDATIONS:
        raise ReportRejected("it recommended an action that is not permitted")
    if report.target_ip not in {s["ip"] for s in case.sources}:
        raise ReportRejected("it targeted a device that is not a source in this incident")
    if any(d.ip not in known_addresses(case) for d in report.affected_devices):
        raise ReportRejected("it named a device that is not part of this incident")
    parts = (*report.summary, *report.timeline, *report.affected_devices, *report.uncertain)
    cited = {seq for part in parts for seq in part.events}
    if invented := sorted(cited - (set(case.events) & set(stored))):
        listed = ", ".join(map(str, invented[:5]))
        raise ReportRejected(f"it cited events that are not part of this incident ({listed})")
    facts = Facts(case)
    for part in parts:
        about = part.ip if isinstance(part, AffectedDevice) else None
        uncertain = any(part is u for u in report.uncertain)
        # What is shown is what has to be checked. Hidden characters could split a word.
        if problem := facts.problem(_plain(part.text), part.events, about, uncertain):
            raise ReportRejected(problem)
    shown = report.model_dump()
    for part in (*shown["summary"], *shown["timeline"], *shown["affected_devices"], *shown["uncertain"]):
        part["text"] = _plain(part["text"])
        part["events"] = list(dict.fromkeys(part["events"]))
    return shown


def cited_in(raw: Any) -> set[int]:
    """Every whole number a report offers as an event, before it is checked."""
    if isinstance(raw, Mapping):
        found = raw.get("events")
        own = {s for s in found if type(s) is int} if isinstance(found, list) else set()
        return own | {s for v in raw.values() if isinstance(v, list) for s in cited_in(v)}
    if isinstance(raw, list):
        return {s for item in raw for s in cited_in(item)}
    return set()


def _plain(text: str) -> str:
    # Printable text has no control or hidden characters, so the slow way can be skipped.
    kept = text if text.isprintable() else "".join(
        c if unicodedata.category(c)[0] != "C" else " " for c in text
    )
    kept = " ".join(kept.split())
    return kept.replace(" \u2014 ", ", ").replace("\u2014", ", ").strip()


# The rule-based investigator. It never reads recorded names or text, only
# addresses, outcomes and counts, so there is nothing in it to be talked into.


def investigate_by_rules(case: CaseFile, notebook: Notebook) -> dict[str, Any]:
    incident = case.incident
    target = max(case.sources, key=lambda s: s["score"])
    seen = [i for i in incident["inputs"] if i["seen"]]
    known = set(case.events)

    def cite(events: Collection[int]) -> list[int]:
        return [s for s in events if s in known][:MAX_CITED]

    use_tool(case, notebook, "list_events", target["ip"])
    use_tool(case, notebook, "get_device", target["ip"])
    use_tool(case, notebook, "token_history")
    for ip in incident["targets"]:
        if ip in case.devices and not case.devices[ip]["decoy"]:
            use_tool(case, notebook, "list_vulnerabilities", ip)

    used = [
        (t, use)
        for t in case.tokens
        for use in t["uses"]
        if use in known and t["event"] in known and case.events[use]["src_ip"] == target["ip"]
    ]
    who = "a household device" if target["household"] else "a device the owner never registered"
    summary = [
        {
            "text": f"{target['ip']}, {who}, matched {len(seen)} "
            f"{'rule' if len(seen) == 1 else 'rules'}: "
            f"{', '.join(i['title'].lower() for i in seen)}. The score is {incident['score']}.",
            "events": cite([i["events"][0] for i in seen]),
        }
    ]
    if used:
        token, use = used[0]
        event = case.events[use]
        summary.append(
            {
                "text": f"Honeytoken {token['number']} was taken from the decoy camera by "
                f"{token['source_ip']} and then used on {event['dst_ip']}. "
                "Nobody has a normal reason to use it.",
                "events": [token["event"], use],
            }
        )
    timeline = [
        {
            "text": f"{entry['src_ip']}: {entry['text']}"
            + (f" (asked for {entry['dst_ip']})" if entry["dst_ip"] else ""),
            "events": cite(entry["events"]),
        }
        for entry in incident["timeline"]
    ]
    timeline = [t for t in timeline if t["events"]]
    if len(timeline) > 14:
        timeline = [*timeline[:6], *timeline[-8:]]

    evidence = [
        case.events[s] for i in seen if i["rule"] not in PROBE_RULES for s in i["events"] if s in known
    ]
    diverted_to = {e["diverted_to"] for e in evidence if e["diverted_to"]}
    affected = []
    for ip in sorted({*incident["targets"], *diverted_to})[:12]:
        touched = [e["seq"] for e in evidence if ip in (e["dst_ip"], e["diverted_to"])]
        if touched:
            affected.append({"ip": ip, "text": _effect(case, ip, touched), "events": cite(touched)})

    first = cite(seen[0]["events"])[:3]
    uncertain = [
        {
            "text": f"Who controls {target['ip']} is unknown. A gateway sees only its "
            "network and hardware address, and both can be copied.",
            "events": first,
        }
    ]
    diverted = [s for s, e in case.events.items() if e["decision"] == "divert"]
    if diverted:
        uncertain.append(
            {
                "text": "What the source would have done on the real camera is unknown, "
                "because the decoy answered instead.",
                "events": diverted[:3],
            }
        )
    if not used:
        uncertain.append(
            {"text": "A faulty or badly set up device could cause a similar pattern.", "events": first}
        )

    action = response_level(target["score"])
    if target["household"] and action in ("divert", "block"):
        action = "request_approval"
    return {
        "summary": summary,
        "timeline": timeline,
        "affected_devices": affected,
        "confidence": "high" if used else "medium" if len(seen) > 1 else "low",
        "uncertain": uncertain,
        "recommended_action": action,
        "target_ip": target["ip"],
    }


def _effect(case: CaseFile, ip: str, touched: list[int]) -> str:
    """What happened to a device, from the gateway's decision on each request."""
    events = [case.events[s] for s in touched]
    if any(e["diverted_to"] == ip and e["outcome"] == "answered" for e in events):
        return "The decoy. It answered diverted requests in place of the real camera. It holds nothing real."
    if case.devices.get(ip, {}).get("decoy"):
        return "The decoy. It holds nothing real."
    arrived = [e for e in events if e["decision"] == "allow"]
    diverted = sum(e["decision"] == "divert" for e in events)
    if any(e["auth"] == "accepted" for e in arrived):
        text = "Accepted a login from the source."
    elif arrived:
        text = "Received requests. No login was accepted."
    elif diverted:
        return f"Was asked for, but not reached: the gateway diverted {_count(diverted)} to the decoy."
    else:
        return "Requests to it were blocked."
    if diverted:
        text += f" The gateway diverted {_count(diverted)} to the decoy instead."
    return text


def _count(requests: int) -> str:
    return "1 request" if requests == 1 else f"{requests} requests"
