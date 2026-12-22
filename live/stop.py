#!/usr/bin/env python3
"""Stops SENTINEL: one command, the opposite of ./live/start.py.

It signals the running start.py, which shuts the server and the dashboard down in
order (and deletes the live records). If start.py is not running but its server or
dashboard somehow still is, it stops those directly. It touches only SENTINEL's
own processes, matched by their command, never anything else on the Mac.
"""

import os
import signal
import socket
import subprocess
import sys
import time

PORTS = (8000, 3000)  # the SENTINEL server and the dashboard
WAIT_SECONDS = 15


def _processes() -> list[tuple[int, str]]:
    out = subprocess.run(["ps", "-axww", "-o", "pid=,command="], capture_output=True, text=True).stdout
    rows: list[tuple[int, str]] = []
    me = os.getpid()
    for line in out.splitlines():
        pid_text, _, command = line.strip().partition(" ")
        try:
            pid = int(pid_text)
        except ValueError:
            continue
        if pid != me and command:
            rows.append((pid, command))
    return rows


def _name(command: str) -> str | None:
    """Which SENTINEL part a command is, or None if it is not one of ours.

    The program that runs (argv[0]) must be the right interpreter, so a shell whose
    command line merely mentions the script (as a one-liner might) is never mistaken
    for it. The interpreter path may be "Python.framework", so the check ignores case.
    """
    interpreter = command.split(" ", 1)[0].lower()
    if "python" in interpreter and "live/start.py" in command:
        return "launcher"
    if "python" in interpreter and ("sentinel.live" in command or "sentinel.guided" in command):
        return "SENTINEL server"
    if "node" in interpreter and "next" in command and "start" in command and "3000" in command:
        return "dashboard"
    return None


def _found() -> dict[int, str]:
    return {pid: name for pid, command in _processes() if (name := _name(command))}


def _port_busy(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def _term(pids: list[int]) -> None:
    for pid in pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass


def _stopped() -> bool:
    return not _found() and not any(_port_busy(p) for p in PORTS)


def main() -> int:
    found = _found()
    if _stopped():
        print("SENTINEL is not running.")
        return 0

    launchers = [pid for pid, name in found.items() if name == "launcher"]
    if launchers:
        print("Stopping SENTINEL.", flush=True)
        _term(launchers)  # its own handler stops the server and the dashboard in order
    else:
        print("Stopping SENTINEL (server and dashboard).", flush=True)
        _term([pid for pid in found])

    deadline = time.monotonic() + WAIT_SECONDS
    while time.monotonic() < deadline:
        if _stopped():
            print("SENTINEL is stopped.")
            return 0
        time.sleep(0.3)

    # Anything left is terminated directly, ports included, but only our own processes.
    _term([pid for pid in _found()])
    for port in PORTS:
        if _port_busy(port):
            holders = subprocess.run(
                ["lsof", "-ti", f"tcp:{port}", "-sTCP:LISTEN"], capture_output=True, text=True
            ).stdout.split()
            ours = {pid for pid, command in _processes() if str(pid) in holders and _name(command)}
            _term(list(ours))
    time.sleep(1.5)
    if _stopped():
        print("SENTINEL is stopped.")
        return 0

    left = sorted(set(_found().values()))
    busy = [p for p in PORTS if _port_busy(p)]
    print(
        f"\nSTOPPED PART-WAY: still running {left or 'nothing named'}, ports still in use {busy}."
        "\nStop it in the start.py window with Ctrl+C, then run this again.",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
