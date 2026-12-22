"""Measures the detection rules on the harder cases.

    python -m accuracy.evaluate before --half tuning
    python -m accuracy.evaluate before --half final --quiet

Fixed before the first measurement:
- Each case runs five times with different device addresses.
- An attack is caught when every run gives an attacking device an incident with a
  score of 25 or more, the alert level. Otherwise it is missed.
- It is stopped when every run ends with every attacking device blocked, or, for a
  household device, with the owner asked to approve the block.
- A normal case is a false alarm when any run gives any device a score of 25 or more
  or starts any response.
- Times are simulated seconds from the attack's first request.
"""

import argparse
import hashlib
import json
import statistics
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sentinel.detection import RULES

from .cases import CASES, Case
from .split import SPLIT_SEED, halves
from .stage import START, staged

SEEDS = (1, 2, 3, 4, 5)
ALERT = 25
HERE = Path(__file__).parent
FROZEN = ("cases.py", "stage.py", "split.py")


def run_once(case: Case, seed: int) -> dict[str, Any]:
    with staged(seed) as stage:
        world, first = stage.world, {"alert": None, "block": None}
        began: list[float] = []
        observe = world.home.gateway.on_event
        top: dict[str, int] = {}

        def watch(event: Any) -> None:
            observe(event)
            if event.origin != "home":
                return
            world.detector.update()
            for report in world.detector.reports():
                for ip in report["sources"]:
                    top[ip] = max(top.get(ip, 0), report["score"])
            if top and max(top.values()) >= ALERT and first["alert"] is None:
                first["alert"] = stage.now
            if first["block"] is None and any(a.kind == "block" for a in world.defence._actions.values()):
                first["block"] = stage.now

        world.home.gateway.on_event = watch
        quiet_until = world.home.gateway.last_seq
        actors = case.run(stage)
        stage.wait(30)
        ips = {d.ip for d in actors}
        events = [e for e in world.home.gateway.drain_events() if e.seq > quiet_until]
        mine = [e for e in events if e.src_ip in ips and e.origin == "home"]
        began.append(datetime.fromisoformat(mine[0].ts).timestamp())
        actions = list(world.defence._actions.values())
        blocked = {a.source_ip for a in actions if a.kind == "block" and not a.household}
        asked = {a.source_ip for a in actions if a.kind == "block" and a.household}
        acted = [a for a in actions if a.household and a.enforced_at]
        since = lambda at: None if at is None else round(at - began[0], 1)  # noqa: E731
        rules = sorted(
            {i["rule"] for r in world.detector.reports() for i in r["inputs"] if i["seen"] and ips & set(r["sources"])}
        )
        return {
            "seed": seed,
            "score": max((top.get(ip, 0) for ip in ips), default=0),
            "alerted": any(top.get(ip, 0) >= ALERT for ip in ips),
            "anyone_alerted": any(score >= ALERT for score in top.values()),
            "responses": sorted({f"{a.kind}{' (owner asked)' if a.household else ''}" for a in actions}),
            "stopped": ips <= blocked | asked,
            "blocked": bool(blocked),
            "acted_on_household_without_owner": len(acted),
            "alert_after": since(first["alert"]),
            "block_after": since(first["block"]),
            "rules": rules,
        }


def run_case(case: Case) -> dict[str, Any]:
    runs = [run_once(case, seed) for seed in SEEDS]
    result = {"id": case.id, "attack": case.attack, "title": case.title, "runs": runs}
    if case.attack:
        result["caught"] = all(r["alerted"] for r in runs)
        result["stopped"] = all(r["stopped"] for r in runs)
    else:
        result["false_alarm"] = any(r["anyone_alerted"] or r["responses"] for r in runs)
        result["blocked"] = any(r["blocked"] for r in runs)
    return result


def median(values: list[float | None]) -> float | None:
    known = [v for v in values if v is not None]
    return round(statistics.median(known), 1) if known else None


def summary(results: list[dict[str, Any]]) -> dict[str, Any]:
    attacks = [r for r in results if r["attack"]]
    normals = [r for r in results if not r["attack"]]
    caught = [r for r in attacks if r["caught"]]
    stopped = [r for r in attacks if r["stopped"]]
    return {
        "attacks": len(attacks),
        "caught": len(caught),
        "missed": [r["id"] for r in attacks if not r["caught"]],
        "stopped": len(stopped),
        "normal_cases": len(normals),
        "false_alarms": [r["id"] for r in normals if r["false_alarm"]],
        "wrongly_blocked": [r["id"] for r in normals if r["blocked"]],
        "median_seconds_to_alert": median([x["alert_after"] for r in caught for x in r["runs"]]),
        "median_seconds_to_block": median([x["block_after"] for r in stopped for x in r["runs"]]),
        "acted_on_household_without_owner": sum(
            x["acted_on_household_without_owner"] for r in results for x in r["runs"]
        ),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("name", help="name of the result, such as before or after")
    parser.add_argument("--half", choices=("tuning", "final"), required=True)
    parser.add_argument("--quiet", action="store_true", help="save the result without showing it")
    parser.add_argument("--try", dest="trial", action="store_true", help="show the result without saving it")
    options = parser.parse_args()
    if options.trial and options.half == "final":
        parser.error("the final half is run once and always saved")
    wanted = set(halves()[options.half])
    results = [run_case(c) for c in CASES if c.id in wanted]
    report = {
        "name": options.name,
        "half": options.half,
        "source_type": "controlled_simulation",
        "measured_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "runs_per_case": len(SEEDS),
        "split_seed": SPLIT_SEED,
        "cases_sha256": {n: hashlib.sha256((HERE / n).read_bytes()).hexdigest() for n in FROZEN},
        "rules": [{"id": r.id, "weight": r.weight, "when": r.when} for r in RULES],
        "summary": summary(results),
        "cases": results,
    }
    if not options.trial:
        target = HERE / "results" / f"{options.name}-{options.half}.json"
        target.parent.mkdir(exist_ok=True)
        if target.exists():
            parser.error(f"{target.name} exists. A recorded result is not replaced.")
        target.write_text(json.dumps(report, indent=1) + "\n")
        print("saved", target.name)
    if options.quiet:
        return
    for r in results:
        verdict = (("caught" if r["caught"] else "MISSED") + (", stopped" if r["stopped"] else "")) if r["attack"] else (
            "FALSE ALARM" if r["false_alarm"] else "quiet")
        x = r["runs"][0]
        scores = "/".join(str(y["score"]) for y in r["runs"])
        print(f"{r['id']:20} {verdict:18} score {scores:16} alert {x['alert_after']} block {x['block_after']} {x['rules']} {x['responses']}")
    print(json.dumps(report["summary"], indent=1))


if __name__ == "__main__":
    main()
