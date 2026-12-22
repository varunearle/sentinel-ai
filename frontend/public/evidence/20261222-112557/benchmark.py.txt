"""Measures SENTINEL over its public API and writes the evidence the Results page shows.

    python benchmark.py http://localhost:8000
    python benchmark.py https://sentinel-ai-api-mjys.onrender.com

It starts 10 labs at once. Each lab runs three attacks, three guest visits and one
infected owner's phone, with a reset before each. The server measures how long it
took from receiving the fake key to an active block, and to a block confirmed by
its own test request, with time.perf_counter_ns inside one process. This is server
processing time. It holds no network time. Everything is a controlled simulation. Labs are deleted at the end. Needs httpx (requirements-dev.txt).
"""

import argparse
import asyncio
import hashlib
import json
import platform
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

LABS = 10
PLAN = ("attack", "guest", "attack", "guest", "attack", "guest", "phone")
STEPS = ("scan", "password", "files", "token")
ALERT_FROM = 25
FRONTEND = Path(__file__).resolve().parents[1] / "frontend"


class LabClient:
    def __init__(self, http: httpx.AsyncClient, token: str) -> None:
        self._http = http
        self._headers = {"Authorization": f"Bearer {token}"}

    async def post(self, path: str) -> dict[str, Any]:
        response = await self._http.post(path, headers=self._headers)
        response.raise_for_status()
        return response.json()

    async def close(self) -> None:
        await self._http.delete("/api/session", headers=self._headers)


def address(state: dict[str, Any], key: str) -> str:
    return next(d["ip"] for d in state["home"] if d["key"] == key)


def outcome(state: dict[str, Any], source: str) -> dict[str, Any]:
    """What one device's incident and responses look like now."""
    incidents = [i for i in state["incidents"] if source in i["sources"]]
    actions = [a for a in state["actions"] if a["source_ip"] == source]
    checks = [c for a in actions for c in a["checks"]]
    return {
        "score": max((i["score"] for i in incidents), default=0),
        "detected": any(i["score"] >= ALERT_FROM for i in incidents),
        "tests_sent": len(checks),
        "tests_passed": sum(c["passed"] for c in checks),
        "actions": [{"kind": a["kind"], "status": a["status"]} for a in actions],
    }


async def attack(lab: LabClient) -> dict[str, Any]:
    for step in STEPS:
        state = await lab.post(f"/api/attack/{step}")
    source = address(state, "attacker")
    found = outcome(state, source)
    block = next((a for a in state["actions"] if a["kind"] == "block"), None)
    last = max(e["seq"] for e in state["events"])
    # The block counts only if the attacker's next real requests are all stopped.
    after = await lab.post(f"/api/attack/scan?after={last}")
    tries = [
        e for e in after["events"]
        if e["seq"] > last and e["src_ip"] == source and e["origin"] == "home"
    ]
    timing = (block or {}).get("timing") or {}
    return {
        **found,
        "contained": bool(block and block["status"] == "active" and tries)
        and all(e["decision"] == "block" for e in tries),
        "later_requests": len(tries),
        "later_requests_stopped": sum(e["decision"] == "block" for e in tries),
        "clock": timing.get("clock"),
        "enforced_ms": timing.get("enforced_ms"),
        "confirmed_ms": timing.get("confirmed_ms"),
    }


async def guest(lab: LabClient) -> dict[str, Any]:
    state = await lab.post("/api/scenario/guest")
    found = outcome(state, address(state, "guest_phone"))
    return {**found, "false_alarm": found["detected"] or bool(found["actions"])}


async def phone(lab: LabClient) -> dict[str, Any]:
    state = await lab.post("/api/scenario/phone")
    found = outcome(state, address(state, "owner_phone"))
    statuses = {a["status"] for a in found["actions"]}
    return {
        **found,
        "asked_owner": "pending_approval" in statuses,
        "acted_without_owner": bool(statuses & {"active", "unconfirmed"}),
    }


KINDS = {"attack": attack, "guest": guest, "phone": phone}


async def run_lab(http: httpx.AsyncClient, number: int) -> list[dict[str, Any]]:
    created = await http.post("/api/session")
    created.raise_for_status()
    lab = LabClient(http, created.json()["token"])
    runs = []
    try:
        for i, kind in enumerate(PLAN):
            run = {"lab": number, "kind": kind, "started_at": datetime.now(UTC).isoformat()}
            try:
                if i:
                    await lab.post("/api/session/reset")
                run |= {"completed": True, **await KINDS[kind](lab)}
            except (httpx.HTTPError, KeyError, StopIteration, ValueError) as error:
                run |= {"completed": False, "error": type(error).__name__}
            runs.append(run)
    finally:
        await lab.close()
    return runs


async def measure(target: str) -> dict[str, Any]:
    started = datetime.now(UTC)
    async with httpx.AsyncClient(base_url=target, timeout=90) as http:
        health = (await http.get("/api/health")).raise_for_status().json()
        per_lab = await asyncio.gather(*(run_lab(http, n + 1) for n in range(LABS)))
    source = Path(__file__).read_bytes()
    return {
        "run_id": started.strftime("%Y%m%d-%H%M%S"),
        "started_at": started.isoformat(),
        "finished_at": datetime.now(UTC).isoformat(),
        "source_type": health["source_type"],
        "target": target,
        "server_version": health.get("version", "unknown"),
        "client": f"Python {platform.python_version()}, httpx {httpx.__version__}",
        "command": f"python benchmark.py {target}",
        "labs_at_once": LABS,
        "script_sha256": hashlib.sha256(source).hexdigest(),
        "runs": [run for runs in per_lab for run in runs],
    }


def describe(report: dict[str, Any]) -> str:
    lines = [f"run {report['run_id']} against {report['target']} (version {report['server_version']})"]
    for number, run in enumerate(report["runs"], 1):
        facts = {k: v for k, v in run.items() if k not in ("lab", "kind", "started_at", "actions")}
        lines.append(
            f"{number:3} lab {run['lab']:2} {run['kind']:6} "
            + " ".join(f"{k}={v}" for k, v in facts.items())
        )
    failed = sum(not run["completed"] for run in report["runs"])
    lines.append(f"{len(report['runs'])} runs, {failed} failed")
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("target", help="address of the API")
    parser.add_argument("--no-save", action="store_true", help="print only, do not write evidence")
    options = parser.parse_args()
    report = asyncio.run(measure(options.target.rstrip("/")))
    text = describe(report)
    print(text, end="")
    if options.no_save:
        return
    folder = FRONTEND / "public" / "evidence" / report["run_id"]
    folder.mkdir(parents=True)
    data = json.dumps(report, indent=1) + "\n"
    (folder / "results.json").write_text(data)
    (folder / "output.txt").write_text(text)
    shutil.copy(__file__, folder / "benchmark.py.txt")
    (FRONTEND / "evidence" / "latest.json").write_text(data)
    print(f"evidence written to {folder}")


if __name__ == "__main__":
    main()
