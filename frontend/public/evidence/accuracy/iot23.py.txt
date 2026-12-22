"""Tests what can be tested of our signals on recorded traffic from IoT-23.

    python -I accuracy/iot23.py FOLDER_WITH_THE_LOGS

Only the labelled connection logs are used. No packet capture and no malware is
downloaded or run. This never runs in the product and can never block anyone.

Fixed before the first result was seen:
- One case is one local device during ten minutes in which it made a connection.
- It is an attack case when at least one of those connections is labelled malicious.
- A connection nobody answered counts as a probe, as it does in our home.
- The rule is our own two scan limits, unchanged.
- The model is a logistic regression on five numbers per case. Each capture is
  judged by a model that never saw it.
"""

import hashlib
import json
import math
import re
import sys
from collections import Counter, defaultdict
from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path
from types import SimpleNamespace
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from sentinel.detection import (  # noqa: E402
    HOUR,
    SCAN_ADDRESSES,
    SCAN_SECONDS,
    SLOW_ADDRESSES,
    SLOW_SCAN_MINUTES,
    _first_per,
    _slowly,
    _within,
)

BASE = "https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios"
NORMAL = {
    "CTU-Honeypot-Capture-4-1": "Philips Hue lamp",
    "CTU-Honeypot-Capture-5-1": "Amazon Echo",
    "CTU-Honeypot-Capture-7-1/Somfy-01": "Somfy door lock",
}
ATTACK = [f"CTU-IoT-Malware-Capture-{n}-1" for n in (8, 20, 21, 34, 42, 44)]
WINDOW = 600
FEATURES = ("addresses", "ports", "unanswered_share", "connections", "bytes_sent")
UNANSWERED = {"S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR"}
STEPS, RATE, SHRINK = 400, 0.5, 0.001


def is_local(text: str) -> bool:
    ip = ip_address(text)
    return ip.is_private and not ip.is_unspecified and not ip.is_multicast


def is_one_host(text: str) -> bool:
    ip = ip_address(text)
    return not (ip.is_multicast or ip.is_unspecified or text.endswith(".255"))


def read(path: Path) -> list[SimpleNamespace]:
    flows = []
    for line in path.read_text().splitlines():
        if line.startswith("#"):
            continue
        # The labels are separated by spaces in the original files, the rest by tabs.
        row = re.split(r"\t|   +", line)
        if is_local(row[2]) and is_one_host(row[4]):
            at = float(row[0])
            flows.append(
                SimpleNamespace(
                    at=at,
                    ts=datetime.fromtimestamp(at, UTC).isoformat(),
                    src=row[2],
                    dst_ip=row[4],
                    port=(row[6], row[5]),
                    unanswered=row[11] in UNANSWERED,
                    sent=0 if row[9] == "-" else int(row[9]),
                    attack=row[-2].lower() == "malicious",
                    what=row[-1],
                )
            )
    return sorted(flows, key=lambda f: f.at)


def cases_of(name: str, flows: list[SimpleNamespace]) -> list[dict[str, Any]]:
    devices: dict[str, dict[int, list[SimpleNamespace]]] = defaultdict(lambda: defaultdict(list))
    for f in flows:
        devices[f.src][int(f.at // WINDOW)].append(f)
    cases = []
    for windows in devices.values():
        probes = [f for w in windows.values() for f in w if f.unanswered]
        for number, mine in windows.items():
            end = (number + 1) * WINDOW
            now = any(f.unanswered for f in mine)
            fast = [p for p in probes if end - WINDOW - SCAN_SECONDS <= p.at < end]
            slow = [p for p in probes if end - HOUR <= p.at < end]
            cases.append(
                {
                    "capture": name,
                    "attack": any(f.attack for f in mine),
                    "what": sorted({f.what for f in mine if f.attack}),
                    "rule": now
                    and (
                        _within(fast, lambda f: f.dst_ip, SCAN_ADDRESSES, SCAN_SECONDS)
                        or _slowly(_first_per(slow), SLOW_ADDRESSES, SLOW_SCAN_MINUTES)
                    ),
                    "x": [
                        math.log1p(len({f.dst_ip for f in mine})),
                        math.log1p(len({f.port for f in mine})),
                        sum(f.unanswered for f in mine) / len(mine),
                        math.log1p(len(mine)),
                        math.log1p(sum(f.sent for f in mine)),
                    ],
                }
            )
    return cases


def train(cases: list[dict[str, Any]]):
    """Plain logistic regression. Both classes weigh the same, whatever their size."""
    columns = list(zip(*(c["x"] for c in cases), strict=True))
    middle = [sum(c) / len(c) for c in columns]
    spread = [math.sqrt(sum((v - m) ** 2 for v in c) / len(c)) or 1 for c, m in zip(columns, middle, strict=True)]

    def scaled(x: list[float]) -> list[float]:
        return [1.0, *((v - m) / s for v, m, s in zip(x, middle, spread, strict=True))]

    count = Counter(c["attack"] for c in cases)
    rows = [(scaled(c["x"]), float(c["attack"]), 0.5 / count[c["attack"]]) for c in cases]
    w = [0.0] * (len(FEATURES) + 1)
    for _ in range(STEPS):
        slope = [SHRINK * v for v in w]
        for x, y, share in rows:
            error = (_chance(w, x) - y) * share
            for i, v in enumerate(x):
                slope[i] += error * v
        w = [v - RATE * g for v, g in zip(w, slope, strict=True)]
    return lambda x: _chance(w, scaled(x)) >= 0.5


def _chance(w: list[float], x: list[float]) -> float:
    z = sum(a * b for a, b in zip(w, x, strict=True))
    return 1 / (1 + math.exp(-max(-30.0, min(30.0, z))))


def score(cases: list[dict[str, Any]], by: str) -> dict[str, Any]:
    n = Counter((c["attack"], bool(c[by])) for c in cases)
    hit, miss, false, quiet = n[True, True], n[True, False], n[False, True], n[False, False]
    return {
        "attacks_found": hit,
        "attacks_missed": miss,
        "false_alarms": false,
        "correctly_quiet": quiet,
        "recall": round(hit / (hit + miss), 3) if hit + miss else None,
        "precision": round(hit / (hit + false), 3) if hit + false else None,
        "false_alarm_rate": round(false / (false + quiet), 3) if false + quiet else None,
    }


def main() -> None:
    folder = Path(sys.argv[1]).resolve()
    cases, files = [], []
    for name in (*NORMAL, *ATTACK):
        path = folder / (name.replace("/", "_") + ".log")
        flows = read(path)
        cases += cases_of(name, flows)
        files.append(
            {
                "capture": name,
                "device": NORMAL.get(name, "infected device"),
                "url": f"{BASE}/{name}/bro/conn.log.labeled",
                "bytes": path.stat().st_size,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "connections_used": len(flows),
            }
        )
    for name in {c["capture"] for c in cases}:
        judge = train([c for c in cases if c["capture"] != name])
        for c in cases:
            if c["capture"] == name:
                c["model"] = judge(c["x"])
    kinds = sorted({w for c in cases for w in c["what"]})
    report = {
        "source_type": "research_dataset",
        "dataset": "IoT-23, Stratosphere Laboratory",
        "authors": "Sebastian Garcia, Agustin Parmisano, Maria Jose Erquiaga",
        "doi": "10.5281/zenodo.4743746",
        "licence": "CC BY 4.0",
        "measured_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "minutes_per_case": WINDOW // 60,
        "features": FEATURES,
        "files": files,
        "cases": len(cases),
        "attack_cases": sum(c["attack"] for c in cases),
        "rule": score(cases, "rule"),
        "model": score(cases, "model"),
        "by_capture": [
            {
                "capture": f["capture"],
                "device": f["device"],
                "rule": score([c for c in cases if c["capture"] == f["capture"]], "rule"),
                "model": score([c for c in cases if c["capture"] == f["capture"]], "model"),
            }
            for f in files
        ],
        "by_attack": {
            kind: {
                "cases": sum(kind in c["what"] for c in cases),
                "rule_found": sum(kind in c["what"] and c["rule"] for c in cases),
                "model_found": sum(kind in c["what"] and c["model"] for c in cases),
            }
            for kind in kinds
        },
    }
    target = HERE / "results" / "iot23.json"
    target.write_text(json.dumps(report, indent=1) + "\n")
    print(json.dumps({k: v for k, v in report.items() if k != "files"}, indent=None))


if __name__ == "__main__":
    main()
