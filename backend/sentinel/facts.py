"""Checks the sentences of a report against what the gateway recorded.

Free text cannot be proved right by a program. These checks catch the mistakes
that matter most here: naming the wrong device as the one that answered, and
claiming a response, a theft or a break-in that no record shows. A report that
fails is dropped, and the rule-based one is shown instead, so a doubtful
sentence counts against it.
"""

import re
from collections.abc import Collection, Mapping
from typing import Any

SENTENCE = re.compile(r"(?<=[.!?;])\s+|\n+")
ADDRESS = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
EVENT_NUMBER = re.compile(r"\bevents?\s+#?(\d+)", re.I)
SCORE = re.compile(r"\bscore(?:d|s)?(?:\s+(?:of|is|was|reached|at|now))*[\s:]+(\d{1,3})\b", re.I)
ASKED_FOR = re.compile(r"\(?\b(?:asked|asking|meant|intended|addressed) (?:for|to)\b[^).,;]*\)?", re.I)

# In a sentence, <R:ip> is a real device, <D> the decoy and <S> a device that sent the requests.
_REAL = r"<R:([\d.]+)>"
LOGGED_IN = [
    re.compile(rf"\b(?:logged|signed|logging|got|broke|breaking|entered)\b[^<]*{_REAL}", re.I),
    re.compile(rf"\b(?:access(?:ed)?|login) (?:to|on|into|at|of)\b[^<]*{_REAL}[^<]*\b(?:succeeded|successful|worked)", re.I),
    re.compile(rf"\b(?:successful(?:ly)?|gained|accessed|took over|controls?)\b[^<]*{_REAL}", re.I),
    re.compile(rf"\baccepted by\b[^<]*{_REAL}", re.I),
    re.compile(rf"{_REAL}[^<]*\baccept(?:s|ed|ing)?\b", re.I),
    re.compile(rf"{_REAL}[^<]*\b(?:was|were|is|been) (?:accessed|opened|unlocked|entered)\b", re.I),
]
ANSWERED = [
    re.compile(rf"{_REAL}[^<]*\b(?:answered|responded|replied|returned|served|sent back)\b", re.I),
    re.compile(rf"\b(?:answer|response|reply) from\b[^<]*{_REAL}", re.I),
]
_KEY = r"(?:honeytoken|token|key|credential|file)s?"
GAVE_KEY = [
    re.compile(rf"\b{_KEY}\b[^<]*\bfrom\b[^<]*{_REAL}", re.I),
    re.compile(rf"\bfrom\b[^<]*{_REAL}[^<]*\b(?:took|stole|got|obtained|downloaded)\b[^<]*\b{_KEY}\b", re.I),
    re.compile(rf"{_REAL}[^<]*\b(?:gave|handed|leaked|provided|returned|served)\b[^<]*\b{_KEY}\b", re.I),
]
NOT_SAID = re.compile(
    r"\b(?:not|no|never|nobody|nothing|without|n't|instead|divert\w*|redirect\w*|rerout\w*|gateway"
    r"|tr(?:y|ied|ies|ying)|attempt\w*|asked|rejected|refused|failed)\b|n't\b",
    re.I,
)
JUST_DENIED = re.compile(r"(?:\b(?:never|not|nobody|no one|(?:tried|trying|attempted|failed) to)|n't)\s+(?:\w+\s+)?$", re.I)
HEDGED = re.compile(
    r"\b(?:unknown|unclear|uncertain|may|might|could|would|if|whether|cannot|possibl\w*|not known|not sure"
    r"|does not show|do not show|no evidence)\b",
    re.I,
)
NEGATED = re.compile(r"\b(?:no|not|never|nothing|cannot|without|unknown)\b", re.I)

_DONE = r"\b(?:was|were|is|are|been|being|got|gateway|sentinel|policy|engine|rules?)(?: \w+ly| then| now| already| has| have)?"
BLOCKED = re.compile(_DONE + r" (?:blocked|stopped)\b", re.I)
NOT_BLOCKED = re.compile(r"\b(?:nothing|no request|no requests|nobody) (?:was|were|has been) (?:blocked|stopped)\b", re.I)
DIVERTED = re.compile(_DONE + r" (?:diverted|redirected|rerouted)\b", re.I)
UNDONE = re.compile(r"\b(?:undone|undid|unblocked|lifted)\b", re.I)
OWNER = re.compile(
    r"\bowner(?: has| already)? (?:approved|confirmed|rejected|allowed|agreed|said|authori[sz]ed)\b"
    r"|\b(?:approved|confirmed|rejected|authori[sz]ed) by the owner\b",
    re.I,
)
USED_KEY = re.compile(rf"\b(?:re)?used\b[^<.]*\b(?:honeytoken|token|key)\b|\b(?:honeytoken|token|key)\b[^<.]*\bwas (?:re)?used\b", re.I)
UNLOCKED = re.compile(r"\b(?:unlocked|door (?:was )?opened|opened the (?:door|lock))\b", re.I)
BROKEN_IN = re.compile(r"\b(?:compromis\w+|infected|hacked|breached|malware|ransomware|botnet|exfiltrat\w+|backdoor|rootkit)\b", re.I)
SAFE = re.compile(r"\b(?:is|are|was|were) (?:\w+ )?(?:safe|harmless|trusted|legitimate|authori[sz]ed|benign)\b", re.I)
CVE = re.compile(r"\bCVE-?\d", re.I)

NAMES = {
    "camera": r"(?:(?:real|security|home|smart|ip) )*camera",
    "lock": r"(?:(?:smart|front|door|real) )*lock",
    "bulb": r"(?:smart )?(?:bulb|light)",
    "speaker": r"(?:smart )?speaker",
    "hub": r"(?:smart )?hub",
}


def find_problem(
    text: str, case: Any, events: Collection[int] = (), about: str | None = None, uncertain: bool = False
) -> str | None:
    """Why this text cannot be shown, or None. `about` is the device a line is listed under."""
    known = {ip for e in case.events.values() for ip in (e["src_ip"], e["dst_ip"], e["diverted_to"]) if ip}
    if any(ip not in known | set(case.devices) for ip in ADDRESS.findall(text)):
        return "it named an address that is not part of this incident"
    if any(int(n) not in case.events for n in EVENT_NUMBER.findall(text)):
        return "it named an event that is not part of this incident"
    if CVE.search(text):
        return "it named a vulnerability number that no record supports"
    scores = {case.incident["score"], *(s["score"] for s in case.sources)}
    if any(int(n) not in scores for n in SCORE.findall(text)):
        return "it stated a score that is not the recorded one"
    for sentence in SENTENCE.split(text):
        if uncertain and HEDGED.search(sentence):
            continue
        if problem := _answers(sentence, case, events, about) or _responses(sentence, case):
            return problem
    return None


def _answers(sentence: str, case: Any, cited: Collection[int], about: str | None) -> str | None:
    marked = _mark(sentence, case)
    if about and about in _real_devices(case) and "<" not in marked:
        marked = f"<R:{about}> {marked}"
    for patterns, needs_login in ((LOGGED_IN, True), (ANSWERED, False)):
        for match in _matches(patterns, marked):
            if not _supported(case, match[1], cited, about, needs_login):
                return "it said a device answered that the gateway did not let answer"
    # Every honeytoken comes from the decoy, so no real device can have handed one out.
    if any(True for _ in _matches(GAVE_KEY, marked)):
        return "it said a real device handed out a key or file, which no record shows"
    return None


def _matches(patterns: list[re.Pattern[str]], marked: str):
    for pattern in patterns:
        for match in pattern.finditer(marked):
            if not NOT_SAID.search(match[0]) and not JUST_DENIED.search(marked[: match.start()]):
                yield match


def _supported(case: Any, ip: str, cited: Collection[int], about: str | None, needs_login: bool) -> bool:
    """Whether the gateway let this device answer, and accept a login if that is claimed."""

    def shows(event: Mapping[str, Any]) -> bool:
        answered = event["decision"] == "allow" and event["outcome"] == "answered"
        return answered and (event["auth"] == "accepted" or not needs_login)

    asked = [e for e in case.events.values() if e["dst_ip"] == ip and e["origin"] == "home"]
    own = [e for e in asked if e["seq"] in cited]
    if about is None and own and all(e["decision"] != "allow" for e in own):
        return False  # its own evidence says otherwise
    return any(map(shows, asked))


def _responses(sentence: str, case: Any) -> str | None:
    events, defence = case.events.values(), case.defence
    negated = NEGATED.search(sentence)

    def did(kind: str) -> bool:
        return any(a["kind"] == kind and a["enforced"] for a in defence)

    blocked = did("block") or any(e["decision"] == "block" for e in events)
    diverted = did("divert") or any(e["decision"] == "divert" for e in events)
    if NOT_BLOCKED.search(sentence):
        return "it contradicted the recorded response" if blocked else None
    if negated:
        return None
    if (
        (BLOCKED.search(sentence) and not blocked)
        or (DIVERTED.search(sentence) and not diverted)
        or (UNDONE.search(sentence) and not any(a["status"] == "undone" for a in defence))
        or (OWNER.search(sentence) and not any(a["approved"] or a["status"] == "rejected" for a in defence))
    ):
        return "it claimed a response that no record shows"
    if USED_KEY.search(sentence) and not any(t["uses"] for t in case.tokens):
        return "it claimed that a honeytoken was used, which no record shows"
    if UNLOCKED.search(sentence) and not any(
        e["path"] == "/unlock" and e["auth"] == "accepted" and e["decision"] == "allow" for e in events
    ):
        return "it claimed that a lock was opened, which no record shows"
    if BROKEN_IN.search(sentence) or SAFE.search(sentence):
        return "it stated something about a device that no event can show"
    return None


def _real_devices(case: Any) -> set[str]:
    senders = {s["ip"] for s in case.sources}
    asked = {e["dst_ip"] for e in case.events.values() if e["dst_ip"]}
    decoys = _decoys(case)
    return (asked | set(case.devices)) - senders - decoys


def _decoys(case: Any) -> set[str]:
    named = {ip for ip, d in case.devices.items() if d["decoy"]}
    return named | {e["diverted_to"] for e in case.events.values() if e["diverted_to"]}


def _mark(sentence: str, case: Any) -> str:
    """Replace addresses and device names by what they stand for."""
    senders, decoys, real = {s["ip"] for s in case.sources}, _decoys(case), _real_devices(case)
    text = ASKED_FOR.sub(" asked ", sentence).replace("<", " ").replace(">", " ")

    def address(match: re.Match[str]) -> str:
        ip = match[0]
        return "<S>" if ip in senders else "<D>" if ip in decoys else f"<R:{ip}>" if ip in real else ip

    text = ADDRESS.sub(address, text)
    text = re.sub(r"\b(?:decoy|fake|honeypot)(?: (?:ip )?(?:camera|device))?\b(?: \w+)??(?=\W|$)", "<D>", text, flags=re.I)
    for kind, name in NAMES.items():
        # "the camera at 10.20.0.5" is the device with that address, whatever it is called.
        text = re.sub(rf"\b{name}\s*(?:at|with address|with the address|[(,])?\s*(<[^>]+>)\)?", r"\1", text, flags=re.I)
        text = re.sub(rf"(<[^>]+>),?\s*\(?(?:the|a)\s+{name}\b\)?", r"\1", text, flags=re.I)
        if ip := _device_of(kind, case):
            text = re.sub(rf"\b{name}\b", f"<R:{ip}>", text, flags=re.I)
    return text


def _device_of(kind: str, case: Any) -> str | None:
    if kind == "camera":  # the device that requests were diverted away from
        for event in case.events.values():
            if event["diverted_to"]:
                return event["dst_ip"]
    decoys = _decoys(case)
    return next((ip for ip, d in case.devices.items() if d["type"] == kind and ip not in decoys), None)
