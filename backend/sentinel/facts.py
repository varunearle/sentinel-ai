"""Checks the sentences of a report against what the gateway recorded.

Free text cannot be proved right by a program. These checks catch the mistakes
that matter most here: naming the wrong device as the one that answered, and
claiming a response, a theft or a break-in that no record shows. A report that
fails is dropped, and the rule-based one is shown instead, so a doubtful
sentence counts against it.
"""

import re
from collections.abc import Collection, Mapping
from functools import cache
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
    re.compile(rf"{_REAL}[^<]*\blet\b[^<]{{0,30}}\bin\b", re.I),
    re.compile(rf"\b(?:inside|view(?:ed)?|browsed?|read|opened)\b[^<]*{_REAL}", re.I),
    re.compile(rf"\baccepted by\b[^<]*{_REAL}", re.I),
    re.compile(rf"{_REAL}[^<]*\baccept(?:s|ed|ing)?\b", re.I),
    re.compile(rf"{_REAL}[^<]*\b(?:was|were|is|been) (?:accessed|opened|unlocked|entered)\b", re.I),
]
ANSWERED = [
    re.compile(rf"{_REAL}[^<]*\b(?:answered|responded|replied|returned|served|sent back)\b", re.I),
    re.compile(rf"\b(?:answer|response|reply) from\b[^<]*{_REAL}", re.I),
]
_KEY = r"(?:honeytoken|token|key|credential|file|config(?:uration)?|backup)s?"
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
UNLOCKED = re.compile(r"\b(?:unlocked|door (?:was )?opened|opened the (?:door|lock)|(?:door|lock) (?:is|was) (?:now )?open(?:ed)?)\b", re.I)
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


DATE = re.compile(r"\b\d{4}-\d\d-\d\d(?:[T ]\d\d:\d\d(?::\d\d)?)?")
LINK = re.compile(r"://|\bwww\.|\S@\S+\.\w|\+?\d[\d ()-]{8,}\d")
CLAUSE = re.compile(r",\s+|\s+(?:and|but|so|while|then|because)\s+", re.I)
MAX_SENTENCES = 12


class Facts:
    """What the records of one incident show, worked out once for a whole report."""

    def __init__(self, case: Any) -> None:
        self.case = case
        # The owner opening the door is normal, so it is no part of the incident. Without
        # this, a report could use it to say that a fake key opened the lock.
        parts = (*case.incident["inputs"], *case.incident["timeline"])
        evidence = {seq for part in parts for seq in part["events"]}
        self.events = events = [
            e
            for e in case.events.values()
            if e["path"] != "/unlock" or e["auth"] != "accepted" or e["seq"] in evidence
        ]
        self.senders = {s["ip"] for s in case.sources}
        self.decoys = {ip for ip, d in case.devices.items() if d["decoy"]}
        self.decoys |= {e["diverted_to"] for e in events if e["diverted_to"]}
        self.real = {e["dst_ip"] for e in events if e["dst_ip"]} | set(case.devices)
        self.real -= self.senders | self.decoys
        self.known = {ip for e in events for ip in (e["src_ip"], e["dst_ip"], e["diverted_to"]) if ip}
        self.known |= set(case.devices)
        self.scores = {case.incident["score"], *(s["score"] for s in case.sources)}
        self.names = [
            (*_name_patterns(name), ip) for kind, name in NAMES.items() for ip in [self._device_of(kind)]
        ]
        done = {a["kind"] for a in case.defence if a["enforced"]}
        self.blocked = "block" in done or any(e["decision"] == "block" for e in events)
        self.diverted = "divert" in done or any(e["decision"] == "divert" for e in events)
        self.undone = any(a["status"] == "undone" for a in case.defence)
        self.owner_answered = any(a["approved"] or a["status"] == "rejected" for a in case.defence)
        self.key_used = any(t["uses"] for t in case.tokens)
        self.unlocked = any(
            e["path"] == "/unlock" and e["auth"] == "accepted" and e["decision"] == "allow" for e in events
        )

    def problem(
        self, text: str, events: Collection[int] = (), about: str | None = None, uncertain: bool = False
    ) -> str | None:
        """Why this text cannot be shown, or None. `about` is the device a line is listed under."""
        if LINK.search(DATE.sub("", ADDRESS.sub("", text))):
            return "it contained a link or contact details"
        if any(ip not in self.known for ip in ADDRESS.findall(text)):
            return "it named an address that is not part of this incident"
        if any(int(n) not in self.case.events for n in EVENT_NUMBER.findall(text)):
            return "it named an event that is not part of this incident"
        if CVE.search(text):
            return "it named a vulnerability number that no record supports"
        if any(int(n) not in self.scores for n in SCORE.findall(text)):
            return "it stated a score that is not the recorded one"
        sentences = SENTENCE.split(text)
        if len(sentences) > MAX_SENTENCES:
            return "it did not have the required form"
        for sentence in sentences:
            clauses = CLAUSE.split(sentence)
            # A guess is a guess only in its own part of the sentence.
            hedged = [uncertain and bool(HEDGED.search(c)) for c in clauses]
            if not all(hedged):
                said = sentence if not any(hedged) else ", ".join(
                    c for c, guess in zip(clauses, hedged, strict=True) if not guess
                )
                if problem := self._answers(said, events, about):
                    return problem
            for clause, guess in zip(clauses, hedged, strict=True):
                if not guess and (problem := self._responses(clause)):
                    return problem
        return None

    def _answers(self, sentence: str, cited: Collection[int], about: str | None) -> str | None:
        marked = self._mark(sentence)
        if about in self.real and "<" not in marked:
            marked = f"<R:{about}> {marked}"
        for patterns, needs_login in ((LOGGED_IN, True), (ANSWERED, False)):
            for match in _matches(patterns, marked):
                if not self._supported(match[1], cited, about, needs_login):
                    return "it said a device answered that the gateway did not let answer"
        # Every honeytoken comes from the decoy, so no real device can have handed one out.
        if any(True for _ in _matches(GAVE_KEY, marked)):
            return "it said a real device handed out a key or file, which no record shows"
        return None

    def _supported(self, ip: str, cited: Collection[int], about: str | None, needs_login: bool) -> bool:
        """Whether the gateway let this device answer, and accept a login if that is claimed."""

        def shows(event: Mapping[str, Any]) -> bool:
            answered = event["decision"] == "allow" and event["outcome"] == "answered"
            return answered and (event["auth"] == "accepted" or not needs_login)

        asked = [e for e in self.events if e["dst_ip"] == ip and e["origin"] == "home"]
        own = [e for e in asked if e["seq"] in cited]
        if about is None and own and all(e["decision"] != "allow" for e in own):
            return False  # its own evidence says otherwise
        return any(map(shows, asked))

    def _responses(self, clause: str) -> str | None:
        if NOT_BLOCKED.search(clause):
            return "it contradicted the recorded response" if self.blocked else None
        if NEGATED.search(clause):
            return None
        if (
            (BLOCKED.search(clause) and not self.blocked)
            or (DIVERTED.search(clause) and not self.diverted)
            or (UNDONE.search(clause) and not self.undone)
            or (OWNER.search(clause) and not self.owner_answered)
        ):
            return "it claimed a response that no record shows"
        if USED_KEY.search(clause) and not self.key_used:
            return "it claimed that a honeytoken was used, which no record shows"
        if UNLOCKED.search(clause) and not self.unlocked:
            return "it claimed that a lock was opened, which no record shows"
        if BROKEN_IN.search(clause) or SAFE.search(clause):
            return "it stated something about a device that no event can show"
        return None

    def _mark(self, sentence: str) -> str:
        """Replace addresses and device names by what they stand for."""
        text = ASKED_FOR.sub(" asked ", sentence).replace("<", " ").replace(">", " ")

        def address(match: re.Match[str]) -> str:
            ip = match[0]
            real = f"<R:{ip}>" if ip in self.real else ip
            return "<S>" if ip in self.senders else "<D>" if ip in self.decoys else real

        text = DECOY_NAME.sub("<D>", ADDRESS.sub(address, text))
        for before, after, alone, ip in self.names:
            # "the camera at 10.20.0.5" is the device with that address, whatever it is called.
            text = after.sub(r"\1", before.sub(r"\1", text))
            if ip:
                text = alone.sub(f"<R:{ip}>", text)
        return text

    def _device_of(self, kind: str) -> str | None:
        if kind == "camera":  # the device that requests were diverted away from
            for event in self.case.events.values():
                if event["diverted_to"]:
                    return event["dst_ip"]
        devices = self.case.devices.items()
        return next((ip for ip, d in devices if d["type"] == kind and ip not in self.decoys), None)


DECOY_NAME = re.compile(r"\b(?:decoy|fake|honeypot)(?: (?:ip )?(?:camera|device))?\b", re.I)


@cache
def _name_patterns(name: str) -> tuple[re.Pattern[str], ...]:
    return (
        re.compile(rf"\b{name}\s*(?:at|with address|with the address|[(,])?\s*(<[^>]+>)\)?", re.I),
        re.compile(rf"(<[^>]+>),?\s*\(?(?:the|a)\s+{name}\b\)?", re.I),
        re.compile(rf"\b{name}\b", re.I),
    )


def _matches(patterns: list[re.Pattern[str]], marked: str):
    for pattern in patterns:
        for match in pattern.finditer(marked):
            if not NOT_SAID.search(match[0]) and not JUST_DENIED.search(marked[: match.start()]):
                yield match


def find_problem(text: str, case: Any, *args: Any, **kwargs: Any) -> str | None:
    """The same for a single text."""
    return Facts(case).problem(text, *args, **kwargs)
