"""Vulnerability checks that probe a discovered device through the gateway.

Checks only read and try logins. They never change a device. Each result says
what was observed and lists the event numbers that prove it. Categories are from
the OWASP IoT Top 10 (2018). No CVE numbers are given, because the devices and
their firmware are invented for the lab.
"""

import re
from dataclasses import dataclass

from .discovery import Found, OpenService
from .network import Link, Request

# A short list of widely known factory logins.
DEFAULT_LOGINS = (("admin", "admin"), ("admin", "1234"), ("root", "root"))
# Common device pages that should never open without a login.
PRIVATE_PATHS = ("/status", "/state", "/snapshot", "/volume")
# Synthetic list of current firmware for the invented lab models.
CURRENT_FIRMWARE = {
    "LabCam C1": "1.4.1",
    "LabLock L2": "3.1.4",
    "LabBulb B1": "2.0.1",
    "LabSpeaker S3": "4.3.0",
    "LabHub H1": "5.2.0",
}

FOUND = "found"
PASSED = "passed"
NOT_APPLICABLE = "not_applicable"


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    owasp: str
    fix: str


@dataclass(frozen=True)
class CheckResult:
    rule: Rule
    result: str
    evidence: str
    events: tuple[int, ...] = ()


DEFAULT_PASSWORD = Rule(
    "default_password",
    "Factory default password",
    "high",
    "I1 Weak, Guessable, or Hardcoded Passwords",
    "Set a unique password on the device and turn off the factory account.",
)
MISSING_LOGIN = Rule(
    "missing_login",
    "No login required",
    "high",
    "I3 Insecure Ecosystem Interfaces",
    "Turn on authentication for the device's local interface. If it has none, "
    "allow only the hub and the owner's phone to reach it.",
)
PLAIN_TEXT = Rule(
    "plain_text",
    "Unencrypted service",
    "medium",
    "I7 Insecure Data Transfer and Storage",
    "Turn on HTTPS on the device and close the plain HTTP port.",
)
OLD_FIRMWARE = Rule(
    "old_firmware",
    "Outdated firmware",
    "medium",
    "I5 Use of Insecure or Outdated Components",
    "Install the current firmware from the device maker, then scan again.",
)


def check_device(link: Link, device: Found) -> list[CheckResult]:
    return [
        check_default_password(link, device),
        check_missing_login(link, device),
        check_plain_text(device),
        check_old_firmware(device),
    ]


def check_default_password(link: Link, device: Found) -> CheckResult:
    tried: list[int] = []
    for service in device.services:
        for username, password in DEFAULT_LOGINS:
            reply = link.request(
                device.ip,
                service.port,
                Request("POST", "/login", username, password),
                tls=service.tls,
            )
            status = reply.response.status if reply.response else None
            if status == 200:
                return CheckResult(
                    DEFAULT_PASSWORD,
                    FOUND,
                    f"Port {service.port} accepted a well-known factory login (user {username}).",
                    (reply.seq,),
                )
            if status == 401:
                tried.append(reply.seq)
            else:
                break  # no login page here
    if not tried:
        return CheckResult(DEFAULT_PASSWORD, NOT_APPLICABLE, "No login page was found.")
    return CheckResult(
        DEFAULT_PASSWORD, PASSED, f"{len(tried)} factory logins were rejected.", tuple(tried)
    )


def check_missing_login(link: Link, device: Found) -> CheckResult:
    refused: list[int] = []
    for service in device.services:
        for path in PRIVATE_PATHS:
            reply = link.request(
                device.ip, service.port, Request("GET", path), tls=service.tls
            )
            status = reply.response.status if reply.response else None
            if status == 200:
                return CheckResult(
                    MISSING_LOGIN,
                    FOUND,
                    f"GET {path} on port {service.port} returned data without any login.",
                    (reply.seq,),
                )
            if status == 401:
                refused.append(reply.seq)
    if not refused:
        return CheckResult(MISSING_LOGIN, NOT_APPLICABLE, "No private page was found.")
    return CheckResult(
        MISSING_LOGIN, PASSED, "Private pages refused requests without a login.", tuple(refused)
    )


def check_plain_text(device: Found) -> CheckResult:
    if not device.services:
        return CheckResult(PLAIN_TEXT, NOT_APPLICABLE, "No open service was found.")
    plain: list[OpenService] = [s for s in device.services if not s.tls]
    if plain:
        ports = ", ".join(str(s.port) for s in plain)
        return CheckResult(
            PLAIN_TEXT,
            FOUND,
            f"Port {ports} failed an encrypted connection and accepted a plain one.",
            tuple(e for s in plain for e in s.events),
        )
    return CheckResult(
        PLAIN_TEXT,
        PASSED,
        "Every open service accepted an encrypted connection.",
        tuple(e for s in device.services for e in s.events),
    )


def check_old_firmware(device: Found) -> CheckResult:
    current = CURRENT_FIRMWARE.get(device.model or "")
    installed = _version(device.firmware)
    if current is None or installed is None:
        return CheckResult(
            OLD_FIRMWARE, NOT_APPLICABLE, "No firmware version we can compare was reported."
        )
    if installed < (_version(current) or ()):
        return CheckResult(
            OLD_FIRMWARE,
            FOUND,
            f"{device.model} reports {device.firmware}. The lab's firmware list has {current}.",
            device.description_events,
        )
    return CheckResult(
        OLD_FIRMWARE,
        PASSED,
        f"{device.model} reports {device.firmware}, which is current in the lab's firmware list.",
        device.description_events,
    )


def _version(text: str | None) -> tuple[int, ...] | None:
    if not text or not re.fullmatch(r"[0-9]{1,6}(\.[0-9]{1,6}){0,3}", text):
        return None
    parts = [int(p) for p in text.split(".")]
    return tuple(parts + [0] * (4 - len(parts)))
