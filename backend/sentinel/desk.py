"""Runs investigations and keeps their reports.

Every incident gets a rule-based report at once. When an AI investigator is set
up, it is asked in the background and its report replaces the rule-based one only
if it passes every check. Detection and blocking are finished before any of this
starts and never wait for it.
"""

import asyncio
import logging
import time
from collections.abc import Callable, Collection
from dataclasses import dataclass, field
from typing import Any, Protocol

from .agent import (
    CaseFile,
    Notebook,
    ReportRejected,
    check_report,
    cited_in,
    investigate_by_rules,
)
from .config import Settings
from .defence import Defence
from .limits import RateLimiter
from .llm import Investigator, InvestigatorFailed, run_with_deadline
from .network import now_iso

log = logging.getLogger("sentinel")

INVESTIGATE_FROM = 25  # an alert
ASK_AI_FROM = 50  # a diversion or more
HOUR, DAY = 3600.0, 86400.0


@dataclass
class Investigations:
    """The reports of one lab. A reset throws this away with everything else."""

    reports: dict[int, dict[str, Any]] = field(default_factory=dict)
    running: set[int] = field(default_factory=set)
    tasks: set[asyncio.Task[None]] = field(default_factory=set)
    noted: dict[int, tuple[str, str, str, bool]] = field(default_factory=dict)


class Bench(Protocol):
    """What the desk needs from a lab. Implemented in sessions.py."""

    lab_id: str
    client: str
    investigations: Investigations
    defence: Defence

    def incidents(self) -> list[dict[str, Any]]: ...
    def case_file(self, incident: dict[str, Any]) -> CaseFile: ...
    def stored(self, events: Collection[int]) -> set[int]: ...
    def is_current(self) -> bool: ...
    def save(self) -> None: ...


class Desk:
    def __init__(
        self,
        settings: Settings,
        investigator: Investigator | None,
        unavailable: str,
        clock: Callable[[], float],
    ) -> None:
        self._settings = settings
        self._investigator = investigator
        self._unavailable = unavailable
        self._hourly = RateLimiter(clock, HOUR)
        self._daily = RateLimiter(clock, DAY)
        self._tasks: set[asyncio.Task[None]] = set()

    def describe(self) -> dict[str, Any]:
        """For the page: which investigator this server uses."""
        label = self._investigator.label if self._investigator else None
        return {"ai": label, "unavailable": self._unavailable or None}

    def refresh(self, bench: Bench) -> None:
        """Bring the reports in line with the incidents. Quick, and never waits."""
        kept = bench.investigations.reports
        incidents = {i["number"]: i for i in bench.incidents() if i["score"] >= INVESTIGATE_FROM}
        for number in set(kept) - set(incidents):
            del kept[number]
        for number, incident in incidents.items():
            report = kept.get(number)
            question = _question(incident)
            if report is None or report["question"] != question:
                made = self._by_rules(bench, incident)
                if made and incident["score"] >= ASK_AI_FROM:
                    self._ask_ai(bench, incident)
            elif report["made_by"] == "rules" and report["evidence_until"] != incident["updated_at"]:
                self._by_rules(bench, incident, report["ai_note"])
            else:
                self._review(bench, report)

    def ask_again(self, bench: Bench, number: int) -> bool:
        """The owner pressed the button. False when there is no such incident."""
        incident = next(
            (i for i in bench.incidents() if i["number"] == number and i["score"] >= INVESTIGATE_FROM),
            None,
        )
        if incident is None:
            return False
        report = bench.investigations.reports.get(number)
        same_evidence = report and report["evidence_until"] == incident["updated_at"]
        if report and report["made_by"] == "ai" and same_evidence:
            return True  # the kept report answers the same question
        if number not in bench.investigations.running:
            if self._by_rules(bench, incident):
                self._ask_ai(bench, incident)
        return True

    def forget(self, investigations: Investigations) -> None:
        """The lab was reset or ended. Stop paying for answers nobody will read."""
        for task in investigations.tasks:
            task.cancel()

    def forget_old(self) -> None:
        self._hourly.forget_old()
        self._daily.forget_old()

    async def close(self) -> None:
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)

    # The two investigators

    def _by_rules(self, bench: Bench, incident: dict[str, Any], ai_note: str | None = None) -> bool:
        started, clock = now_iso(), time.perf_counter()
        case = bench.case_file(incident)
        notebook = _open_notebook(incident)
        raw = investigate_by_rules(case, notebook)
        # Our own report has to pass the same checks as anybody else's.
        try:
            result = check_report(raw, case, bench.stored(cited_in(raw)))
        except ReportRejected:
            # Never let a bad report stop the lab. The one before it stays.
            log.exception("rule-based report rejected")
            return False
        self._keep(bench, incident, "rules", None, started, clock, notebook, result)
        bench.investigations.reports[incident["number"]]["ai_note"] = ai_note or (
            f"The AI investigator did not run: {self._unavailable}." if self._unavailable else None
        )
        return True

    def _ask_ai(self, bench: Bench, incident: dict[str, Any]) -> None:
        number = incident["number"]
        investigations = bench.investigations
        if self._investigator is None or number in investigations.running:
            return
        if refusal := self._over_limit(bench):
            investigations.reports[number]["ai_note"] = f"The AI investigator did not run: {refusal}."
            return
        case = bench.case_file(incident)  # copied now, so a reset cannot mix two labs
        investigations.running.add(number)
        task = asyncio.get_running_loop().create_task(self._run_ai(bench, incident, case))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        investigations.tasks.add(task)
        task.add_done_callback(investigations.tasks.discard)

    def _over_limit(self, bench: Bench) -> str | None:
        limits = self._settings
        if len(self._tasks) >= limits.llm_runs_at_once:
            return "it is busy with other labs"
        if not self._hourly.allow(f"lab:{bench.lab_id}", limits.llm_runs_per_hour_per_lab):
            return "this lab used its AI runs for this hour"
        if not self._hourly.allow(f"client:{bench.client}", limits.llm_runs_per_hour_per_client):
            return "this network address used its AI runs for this hour"
        if not self._daily.allow(f"client:{bench.client}", limits.llm_runs_per_day_per_client):
            return "this network address used its AI runs for today"
        if not self._daily.allow("all", limits.llm_runs_per_day):
            return "the server used its AI runs for today"
        return None

    async def _run_ai(self, bench: Bench, incident: dict[str, Any], case: CaseFile) -> None:
        assert self._investigator is not None
        number = incident["number"]
        started, clock = now_iso(), time.perf_counter()
        notebook = _open_notebook(incident)
        result, problem = None, ""
        try:
            raw = await run_with_deadline(
                self._investigator, case, notebook, self._settings.llm_timeout_seconds
            )
            if bench.is_current():
                result = check_report(raw, case, bench.stored(cited_in(raw)))
        except InvestigatorFailed as error:
            problem = f"The AI investigator failed: {error}."
        except ReportRejected as error:
            problem = f"The AI report was rejected: {error}."
        except Exception:
            log.exception("AI investigation failed")
            problem = "The AI investigator failed: an unexpected error."
        finally:
            bench.investigations.running.discard(number)

        # The lab may have been reset or ended, or the incident may have grown.
        report = bench.investigations.reports.get(number)
        if not bench.is_current() or report is None:
            return
        if report["question"] != _question(incident):
            current = next((i for i in bench.incidents() if i["number"] == number), None)
            if current:
                # This run is over, so it must not count as one in progress.
                self._tasks.discard(asyncio.current_task())
                self._ask_ai(bench, current)
        elif result:
            self._keep(
                bench, incident, "ai", self._investigator.label, started, clock, notebook, result
            )
        else:
            report["ai_note"] = f"{problem} This report comes from the fixed rules."
            bench.defence.note("investigator", "fallback", problem)
        bench.save()

    # Keeping and comparing

    def _keep(
        self,
        bench: Bench,
        incident: dict[str, Any],
        made_by: str,
        model: str | None,
        started: str,
        clock: float,
        notebook: Notebook,
        result: dict[str, Any],
    ) -> None:
        report = {
            "incident": incident["number"],
            "made_by": made_by,
            "model": model,
            "ai_note": None,
            "question": _question(incident),
            "evidence_until": incident["updated_at"],
            "started_at": started,
            "duration_ms": round((time.perf_counter() - clock) * 1000, 1),
            "steps": notebook.steps,
            **result,
            "review": None,
        }
        bench.investigations.reports[incident["number"]] = report
        self._review(bench, report)

    def _review(self, bench: Bench, report: dict[str, Any]) -> None:
        """Let the policy engine judge the recommendation, and log a new verdict."""
        verdict = bench.defence.review(report["target_ip"], report["recommended_action"])
        verdict_key = (report["made_by"], verdict["recommended"], verdict["policy"], verdict["accepted"])
        before = report["review"]
        if before is None or {**before, "ts": ""} != {**verdict, "ts": ""}:
            report["review"] = verdict
        if bench.investigations.noted.get(report["incident"]) != verdict_key:
            bench.investigations.noted[report["incident"]] = verdict_key
            outcome = "accepted" if verdict["accepted"] else "refused"
            who = "The AI" if report["made_by"] == "ai" else "The rule-based investigator"
            text = (
                f"{who} recommended {verdict['recommended']} for {verdict['source_ip']}. "
                f"Policy {outcome} it: {verdict['reason']}"
            )
            bench.defence.note("policy", f"recommendation {outcome}", text, report["summary"][0]["events"])


def _question(incident: dict[str, Any]) -> str:
    """Same question, same answer: more of the same events does not ask again."""
    seen = [i["rule"] for i in incident["inputs"] if i["seen"]]
    return "|".join((str(incident["score"]), ",".join(seen), ",".join(sorted(incident["sources"]))))


def _open_notebook(incident: dict[str, Any]) -> Notebook:
    notebook = Notebook()
    first = [i["events"][0] for i in incident["inputs"] if i["seen"]]
    notebook.add(
        "observe",
        f"Incident {incident['number']}: {incident['title'].lower()}, score {incident['score']}, "
        f"from {', '.join(incident['sources'])}.",
        first,
    )
    return notebook
