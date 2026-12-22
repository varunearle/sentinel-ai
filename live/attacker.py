#!/usr/bin/env python3
"""A tiny attacker, to run on the OTHER laptop against SENTINEL on the Mac.

Plain Python 3, no installs. It knows nothing about the home. It finds devices
by knocking on ports, tries factory passwords, reads a file it should not, and
uses the key it finds there on the lock. SENTINEL sees all of it and defends.

This program never holds the fake key. It reads it from the decoy's own file,
the same way a real attacker would.

Run:  python3 attacker.py 10.20.161.195
Then press 1, 2, 3, 4, 5. Point it only at a Mac you are running SENTINEL on.
"""

import argparse
import base64
import ipaddress
import json
import socket
import sys
import urllib.error
import urllib.request

FIRST, LAST = 2, 63  # ports 8002 to 8063, one per home address
PORT_BASE = 8000
TIMEOUT = 2.0


class Device:
    def __init__(self, port: int, kind: str, model: str) -> None:
        self.port = port
        self.kind = kind
        self.model = model
        self.login: tuple[str, str] | None = None

    def __str__(self) -> str:
        return f"port {self.port}: {self.model or 'a device'} (looks like a {self.kind or 'device'})"


def ask(host: str, port: int, path: str, method: str = "GET", login=None, key=None):
    """One request. Returns (status, body dict) or None when nothing came back."""
    url = f"http://{host}:{port}{path}"
    request = urllib.request.Request(url, method=method)
    request.add_header("Accept", "application/json")
    if login:
        raw = base64.b64encode(f"{login[0]}:{login[1]}".encode()).decode()
        request.add_header("Authorization", f"Basic {raw}")
    if key:
        request.add_header("X-Key", key)
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as answer:
            return answer.status, _json(answer.read())
    except urllib.error.HTTPError as error:
        return error.code, _json(error.read())
    except (urllib.error.URLError, OSError, ConnectionError):
        return None  # closed without a word: blocked, or nothing on that port


def _json(raw: bytes) -> dict:
    try:
        value = json.loads(raw)
        return value if isinstance(value, dict) else {}
    except (ValueError, TypeError):
        return {}


class Attack:
    def __init__(self, host: str) -> None:
        self.host = host
        self.devices: list[Device] = []
        self.key: str | None = None

    def search(self) -> None:
        print("\nSearching the home. Knocking on every address...")
        found = []
        for port in range(PORT_BASE + FIRST, PORT_BASE + LAST + 1):
            answer = ask(self.host, port, "/info")
            if answer and answer[0] == 200:
                body = answer[1]
                found.append(Device(port, str(body.get("type", "")), str(body.get("model", ""))))
        self.devices = found or self.devices
        if not found:
            print("  Nothing answered. Is the address right, and SENTINEL running on the Mac?")
            return
        print(f"  {len(found)} devices answered:")
        for device in found:
            print(f"    {device}")

    def passwords(self) -> None:
        if not self.devices:
            print("\n  Search first (press 1).")
            return
        print("\nTrying the factory password admin/admin on each device...")
        for device in self.devices:
            answer = ask(self.host, device.port, "/login", "POST", login=("admin", "admin"))
            if answer and answer[0] == 200:
                device.login = ("admin", "admin")
                print(f"    {device.model or device.kind} let me in with admin/admin.")
            elif answer and answer[0] == 401:
                print(f"    {device.model or device.kind} refused the factory password.")

    def files(self) -> None:
        cameras = [d for d in self.devices if d.login]
        if not cameras:
            print("\n  No device let me in yet. Try the passwords first (press 2).")
            return
        print("\nOpening files on the devices that let me in...")
        for device in cameras:
            listing = ask(self.host, device.port, "/files", login=device.login)
            names = listing[1].get("files", []) if listing and listing[0] == 200 else []
            for name in names:
                if not isinstance(name, str) or "/" in name:
                    continue
                opened = ask(self.host, device.port, f"/files/{name}", login=device.login)
                text = opened[1].get("text", "") if opened and opened[0] == 200 else ""
                print(f"    {device.model or 'camera'} /files/{name}")
                for line in str(text).splitlines():
                    print(f"      {line}")
                    if line.startswith("lock_token = "):
                        self.key = line.split(" = ", 1)[1].strip()
        print("  Found a lock key in a file." if self.key else "  No key was in any file yet.")

    def use_key(self) -> None:
        if not self.key:
            print("\n  No key yet. Open the camera files first (press 3).")
            return
        locks = [d for d in self.devices if d.kind == "lock"]
        if not locks:
            print("\n  No lock was found by the last search.")
            return
        print("\nUsing the key from the file on the smart lock...")
        for lock in locks:
            answer = ask(self.host, lock.port, "/unlock", "POST", key=self.key)
            if answer is None:
                print("    Nothing came back. SENTINEL has blocked this computer.")
            elif answer[0] == 200:
                print("    The lock opened. (It should not have.)")
            else:
                print(f"    The lock refused the key ({answer[0]}). But SENTINEL now knows the key was stolen.")

    def again(self) -> None:
        print("\nTrying the whole home once more...")
        reached = 0
        for port in range(PORT_BASE + FIRST, PORT_BASE + LAST + 1):
            if ask(self.host, port, "/info"):
                reached += 1
        if reached == 0:
            print("    Every port is silent. SENTINEL has blocked this computer on all of them.")
        else:
            print(f"    {reached} ports still answer.")


def check_address(text: str) -> str:
    address = ipaddress.ip_address(text)  # raises on a name or a bad address
    if address.version != 4 or not address.is_private or address.is_loopback:
        raise ValueError(f"{text} is not a home or phone network address like 10.20.161.195")
    return str(address)


MENU = """
What do you want to do? Type a number and press Enter.
  1  Search the home for devices
  2  Try the factory password on each
  3  Open the camera's files
  4  Use the key from the files on the lock
  5  Try the home again
  q  Quit
> """


def main() -> int:
    parser = argparse.ArgumentParser(description="A tiny attacker for the SENTINEL demo.")
    parser.add_argument("address", help="the Mac's address, e.g. 10.20.161.195")
    try:
        host = check_address(parser.parse_args().address)
    except ValueError as problem:
        print(f"Stopped: {problem}", file=sys.stderr)
        return 1
    print(f"Target: the Mac at {host}. Watch the SENTINEL dashboard on the Mac as you go.")
    attack = Attack(host)
    steps = {"1": attack.search, "2": attack.passwords, "3": attack.files, "4": attack.use_key, "5": attack.again}
    while True:
        try:
            choice = input(MENU).strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if choice in ("q", "quit", "exit"):
            return 0
        step = steps.get(choice)
        if step:
            try:
                step()
            except Exception as problem:  # one bad step must not end the program
                print(f"  That step could not finish: {problem}")
        else:
            print("  Please type 1, 2, 3, 4, 5 or q.")


if __name__ == "__main__":
    socket.setdefaulttimeout(TIMEOUT)
    sys.exit(main())
