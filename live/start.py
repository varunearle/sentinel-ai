#!/usr/bin/env python3
"""Starts SENTINEL on a real network: one command, Ctrl+C stops everything.

Shows in big text what to open on the other laptop. Needs no installs of its own.
"""

import argparse
import ipaddress
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND, FRONTEND = ROOT / "backend", ROOT / "frontend"
PYTHON = BACKEND / ".venv/bin/python"
NEXT = FRONTEND / "node_modules/next/dist/bin/next"
DASHBOARD = "http://localhost:3000"
API = "http://127.0.0.1:8000"

DIGITS = {
    "0": ("███", "█ █", "█ █", "█ █", "███"),
    "1": (" █ ", "██ ", " █ ", " █ ", "███"),
    "2": ("███", "  █", "███", "█  ", "███"),
    "3": ("███", "  █", "███", "  █", "███"),
    "4": ("█ █", "█ █", "███", "  █", "  █"),
    "5": ("███", "█  ", "███", "  █", "███"),
    "6": ("███", "█  ", "███", "█ █", "███"),
    "7": ("███", "  █", "  █", "  █", "  █"),
    "8": ("███", "█ █", "███", "█ █", "███"),
    "9": ("███", "█ █", "███", "  █", "███"),
    ".": (" ", " ", " ", " ", "█"),
    ":": (" ", "█", " ", "█", " "),
}


class Problem(Exception):
    """Something the person can fix. Shown without a traceback."""


def big(text: str) -> str:
    return "\n".join("  " + " ".join(DIGITS[c][row] for c in text) for row in range(5))


def own_address() -> str:
    """The address other computers on this network use for this Mac. Sends nothing."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.0.2.1", 9))  # reserved for documentation; only picks the route
        except OSError:
            raise Problem("This Mac is on no network. Join the phone hotspot first.") from None
        return s.getsockname()[0]


def check_address(text: str) -> str:
    try:
        address = ipaddress.IPv4Address(text)
    except ValueError:
        raise Problem(f"{text} is not an address like 172.20.10.2.") from None
    if not address.is_private or address.is_loopback:
        raise Problem(f"{address} is not on a home or phone network. Turn off any VPN and join the hotspot.")
    return str(address)


def check_free(port: int) -> None:
    for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        with socket.socket(family, socket.SOCK_STREAM) as s:
            s.settimeout(1)
            if s.connect_ex((host, port)) == 0:
                raise Problem(
                    f"Port {port} on this Mac is in use, probably by another copy of SENTINEL."
                    " Stop that one with Ctrl+C in its window, then try again."
                )


def build_if_needed(env: dict[str, str]) -> None:
    built = FRONTEND / ".next/BUILD_ID"
    sources = [FRONTEND / name for name in ("next.config.ts", "package-lock.json")]
    for folder in ("app", "components", "lib", "public"):
        sources += [p for p in (FRONTEND / folder).rglob("*") if p.is_file()]
    if built.exists() and built.stat().st_mtime >= max(p.stat().st_mtime for p in sources):
        return
    print("Building the dashboard. This is needed only after a change.", flush=True)
    done = subprocess.run(["node", NEXT, "build"], cwd=FRONTEND, env=env, capture_output=True, text=True)
    if done.returncode:
        raise Problem(f"The dashboard could not be built:\n{(done.stdout + done.stderr)[-3000:]}")


def fetch(url: str, method: str = "GET") -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, method=method), timeout=3) as r:
        return r.read()


def wait_for(url: str, process: subprocess.Popen, log: Path, name: str) -> None:
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        if process.poll() is not None:
            break
        try:
            fetch(url)
            return
        except OSError:
            time.sleep(0.2)
    raise Problem(f"{name} did not start:\n{log.read_text()[-2000:]}")


def stop(processes: list[subprocess.Popen]) -> None:
    # A second Ctrl+C must not leave a server behind.
    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, signal.SIG_IGN)
    for p in processes:
        if p.poll() is None:
            p.terminate()
    for p in processes:
        try:
            p.wait(8)
        except subprocess.TimeoutExpired:
            p.kill()


def run(options: argparse.Namespace, logs: Path, processes: list[subprocess.Popen]) -> None:
    for needed, hint in ((PYTHON, "backend/.venv"), (NEXT, "frontend/node_modules")):
        if not needed.exists():
            raise Problem(f"{hint} is missing in {ROOT}.")
    address = None if options.guided else check_address(options.address or own_address())
    for port in (8000, 3000):
        check_free(port)
    env = {k: v for k, v in os.environ.items() if k != "NEXT_PUBLIC_API_URL"}
    build_if_needed(env)

    def launch(name: str, command: list, folder: Path) -> tuple[subprocess.Popen, Path]:
        path = logs / f"{name}.log"
        with path.open("w") as out:
            # Its own group, so Ctrl+C reaches this script only, which then stops both in order.
            process = subprocess.Popen(
                command, cwd=folder, env=env, stdout=out, stderr=out, start_new_session=True
            )
        processes.append(process)
        return process, path

    if options.guided:
        print("Starting SENTINEL (guided demo).", flush=True)
        server_command = [PYTHON, "-m", "sentinel.guided"]
    else:
        print("Starting SENTINEL.", flush=True)
        server_command = [PYTHON, "-m", "sentinel.live", "--address", address]
    server = launch("server", server_command, BACKEND)
    page = launch("dashboard", ["node", NEXT, "start", "-H", "127.0.0.1", "-p", "3000"], FRONTEND)
    wait_for(f"{API}/api/health", *server, "The SENTINEL server")
    wait_for(f"{DASHBOARD}/terms", *page, "The dashboard")

    line = "=" * 76
    if options.guided:
        print(
            f"\n{line}\n\n  SENTINEL guided demo: an in-browser simulation, no second laptop.\n\n"
            f"  Open it on this Mac:   {DASHBOARD}\n\n{line}\n\n"
            "  Keep this window open. Press Ctrl+C here to stop everything.\n",
            flush=True,
        )
    else:
        url = json.loads(fetch(f"{API}/api/session", "POST"))["state"]["live"]["address"]
        print(
            f"\n{line}\n\n  OPEN THIS ON THE OTHER LAPTOP:\n\n{big(url.removeprefix('http://'))}\n\n"
            f"  Type it like this:   {url}\n\n{line}\n\n"
            f"  Dashboard, on this Mac only:   {DASHBOARD}\n"
            "  Both laptops must be on the same phone hotspot.\n"
            "  Keep this window open. Press Ctrl+C here to stop everything.\n",
            flush=True,
        )
    if not options.no_browser:
        webbrowser.open(DASHBOARD)
    while True:
        time.sleep(1)
        for name, (process, log) in (("SENTINEL server", server), ("dashboard", page)):
            if process.poll() is not None:
                raise Problem(f"The {name} stopped by itself:\n{log.read_text()[-2000:]}")
        if not options.guided and options.address is None:
            try:
                now = own_address()
            except Problem:
                now = "none"
            if now != address:
                raise Problem(
                    f"The network changed (this Mac was {address}, now {now})."
                    " Join the hotspot again and run the same command."
                )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--address", help="this Mac's address, if the wrong one is found")
    parser.add_argument(
        "--guided",
        action="store_true",
        help="run the in-browser simulation (guided demo) instead of live mode",
    )
    parser.add_argument("--no-browser", action="store_true", help="do not open the dashboard")
    options = parser.parse_args()

    def interrupted(_signal: int, _frame: object) -> None:
        raise KeyboardInterrupt

    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, interrupted)
    processes: list[subprocess.Popen] = []
    with tempfile.TemporaryDirectory(prefix="sentinel-logs-") as folder:
        try:
            run(options, Path(folder), processes)
        except KeyboardInterrupt:
            print("\nStopping.")
        except Problem as problem:
            print(f"\nSTOPPED: {problem}\n", file=sys.stderr)
            return 1
        finally:
            stop(processes)
    print("SENTINEL is stopped.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
