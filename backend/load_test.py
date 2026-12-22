"""Plays many visitors at once against a running copy and writes down what happened.

    python load_test.py https://sentinel-ai-api-mjys.onrender.com --visitors 40

Every visitor opens a lab, runs the guided demo with its pauses, asks for news every
two seconds like the dashboard does, answers an approval, resets, and tries to reach a
neighbour's lab. One extra visitor sends far too many requests, to see whether the
others suffer. All of them share this computer's network address. Labs are deleted at
the end. Needs httpx (requirements-dev.txt). Run it only against your own server.
"""

import argparse
import asyncio
import json
import random
import time
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

POLL_SECONDS = 2.0
PAUSE_SECONDS = 4.0


class Log:
    def __init__(self) -> None:
        self.times: dict[str, list[float]] = defaultdict(list)
        self.statuses: Counter[str] = Counter()
        self.refused: Counter[str] = Counter()
        self.broken: Counter[str] = Counter()


class Visitor:
    def __init__(self, http: httpx.AsyncClient, number: int, log: Log) -> None:
        self.http, self.number, self.log = http, number, log
        self.headers: dict[str, str] = {}
        self.last = 0
        self.pending: str | None = None

    async def call(self, method: str, path: str, name: str) -> tuple[int, Any]:
        started = time.perf_counter()
        try:
            response = await self.http.request(method, path, headers=self.headers)
        except httpx.HTTPError as error:
            self.log.broken[f"{name}: {type(error).__name__}"] += 1
            return 0, None
        self.log.times[name].append((time.perf_counter() - started) * 1000)
        self.log.statuses[str(response.status_code)] += 1
        body = response.json() if response.content else None
        if response.status_code == 429 or response.status_code == 503:
            self.log.refused[f"{name}: {response.status_code} {body['error']['code']}"] += 1
        return response.status_code, body

    async def act(self, path: str, name: str) -> dict[str, Any]:
        status, body = await self.call("POST", path, name)
        if status != 200:
            raise RuntimeError(f"{name} answered {status}")
        self.last = max([self.last, *(e["seq"] for e in body["events"])])
        return body

    async def poll(self) -> None:
        while True:
            await asyncio.sleep(POLL_SECONDS * random.uniform(0.9, 1.1))
            await self.call("GET", f"/api/state?after={self.last}", "poll")


def need(condition: Any, problem: str) -> None:
    if not condition:
        raise RuntimeError(problem)


async def open_lab(visitor: Visitor) -> dict[str, Any]:
    status, body = await visitor.call("POST", "/api/session", "new lab")
    need(status == 201, f"new lab answered {status}")
    visitor.headers = {"Authorization": f"Bearer {body['token']}"}
    state = body["state"]
    need(state["device_check"]["status"] == "done", "the device check did not finish")
    need(not state["incidents"] and not state["actions"], "a new lab was not clean")
    return state


async def guided_demo(visitor: Visitor) -> dict[str, Any]:
    for step in ("scan", "password", "files", "token"):
        state = await visitor.act(f"/api/attack/{step}", "attack step")
        await asyncio.sleep(PAUSE_SECONDS)
    block = next((a for a in state["actions"] if a["kind"] == "block"), None)
    need(block and block["status"] == "active", "the attacker was not blocked")
    need(len(state["incidents"]) == 1, "not exactly one incident")
    need(len({t["source_ip"] for t in state["honeytokens"]}) == 1, "honeytokens of somebody else")
    need(any(t["uses"] for t in state["honeytokens"]), "the fake key was not used")
    before = visitor.last
    after = await visitor.act(f"/api/attack/token?after={before}", "attack step")
    tries = [e for e in after["events"] if e["seq"] > before and e["path"] == "/unlock" and e["origin"] == "home"]
    need(tries and all(e["decision"] == "block" for e in tries), "the last request was not stopped")
    return state


async def visit(visitor: Visitor, everybody: list[Visitor], ready: asyncio.Barrier) -> dict[str, Any]:
    result: dict[str, Any] = {"visitor": visitor.number, "opened": False, "completed": False}
    polling = None
    try:
        try:
            await open_lab(visitor)
            result["opened"] = True
            polling = asyncio.create_task(visitor.poll())
            await guided_demo(visitor)
            await visitor.act("/api/session/reset", "reset")
            visitor.last = 0
            state = await visitor.act("/api/scenario/phone", "scenario")
            waiting = next(a for a in state["actions"] if a["status"] == "pending_approval")
            visitor.pending = waiting["id"]
        finally:
            await ready.wait()  # everybody holds a pending approval now, or has given up
        # With this visitor's own key, a neighbour's pending approval must not exist.
        others = [v for v in everybody if v.pending and v is not visitor]
        if others:
            other = others[visitor.number % len(others)]
            status, _ = await visitor.call("POST", f"/api/actions/{other.pending}/approve", "neighbour")
            need(status == 404, f"a neighbour's approval answered {status}")
            result["isolated"] = True
        decision = "approve" if visitor.number % 2 else "reject"
        state = await visitor.act(f"/api/actions/{visitor.pending}/{decision}", "decision")
        mine = next(a for a in state["actions"] if a["id"] == visitor.pending)
        need(mine["status"] == ("active" if decision == "approve" else "rejected"), "the decision did not hold")
        result["completed"] = True
    except (RuntimeError, StopIteration, KeyError, TypeError) as error:
        result["problem"] = str(error) or type(error).__name__
    finally:
        if polling:
            polling.cancel()
    return result


async def misbehave(http: httpx.AsyncClient, log: Log, seconds: float) -> None:
    """One visitor on the same address who sends about ten requests a second."""
    visitor = Visitor(http, 0, log)
    try:
        await open_lab(visitor)
    except RuntimeError:
        return
    sent = []
    for _ in range(int(seconds * 10)):  # does not wait for answers
        sent.append(
            asyncio.create_task(visitor.call("GET", "/api/state?after=100000", "misbehaving visitor"))
        )
        await asyncio.sleep(0.1)
    await asyncio.gather(*sent)
    await visitor.call("DELETE", "/api/session", "misbehaving visitor")


def spread(values: list[float]) -> dict[str, float]:
    values = sorted(values)
    at = lambda share: round(values[min(len(values) - 1, int(len(values) * share))], 1)  # noqa: E731
    return {"count": len(values), "median_ms": at(0.5), "p95_ms": at(0.95), "max_ms": round(values[-1], 1)}


async def run(options: argparse.Namespace) -> dict[str, Any]:
    started = datetime.now(UTC)
    log, noise = Log(), Log()
    limits = httpx.Limits(max_connections=options.visitors + 10)
    async with httpx.AsyncClient(base_url=options.target, timeout=60, limits=limits) as http:
        health = (await http.get("/api/health")).raise_for_status().json()
        everybody = [Visitor(http, n + 1, log) for n in range(options.visitors)]
        ready = asyncio.Barrier(options.visitors)
        noisy = asyncio.create_task(misbehave(http, noise, 20)) if options.noisy else None
        results = await asyncio.gather(*(visit(v, everybody, ready) for v in everybody))
        if noisy:
            await noisy
        for visitor in everybody:
            if visitor.headers:
                await visitor.call("DELETE", "/api/session", "delete")
    server_errors = sum(n for s, n in log.statuses.items() if s.startswith("5"))
    return {
        "started_at": started.isoformat(),
        "seconds": round((datetime.now(UTC) - started).total_seconds(), 1),
        "target": options.target,
        "server_version": health["version"],
        "source_type": health["source_type"],
        "visitors": options.visitors,
        "network_addresses": 1,
        "labs_opened": sum(r["opened"] for r in results),
        "visits_completed": sum(r["completed"] for r in results),
        "isolation_checks_passed": sum(bool(r.get("isolated")) for r in results),
        "problems": dict(Counter(r["problem"] for r in results if "problem" in r)),
        "statuses": dict(log.statuses),
        "server_errors": server_errors,
        "connection_failures": dict(log.broken),
        "refused": dict(log.refused),
        "response_times": {name: spread(values) for name, values in log.times.items()},
        "misbehaving_visitor": {"statuses": dict(noise.statuses), "refused": dict(noise.refused)}
        if options.noisy
        else None,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("target")
    parser.add_argument("--visitors", type=int, default=40)
    parser.add_argument("--noisy", action="store_true", help="add one visitor who sends too much")
    parser.add_argument("--out", type=Path, help="also write the result to this file")
    options = parser.parse_args()
    options.target = options.target.rstrip("/")
    text = json.dumps(asyncio.run(run(options)), indent=1)
    print(text)
    if options.out:
        options.out.write_text(text + "\n")


if __name__ == "__main__":
    main()
