"""Harder attacks, and normal days that look suspicious.

Written and committed before any detection rule was changed. Each family has two
variants. One goes to the tuning half and one to the final test, see split.py.
A case only sends requests through the simulated gateway, like any other device.
Times are simulated, so an hour takes a moment.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass

from sentinel.deception import BAIT_PATH, DECOY_LOGIN
from sentinel.home import CAMERA_LOGIN, HUB_LOGIN, LOCK_LOGIN, SPEAKER_LOGIN, UNKNOWN_SERVER_IP
from sentinel.network import SUBNET_PREFIX, Request

from .stage import Device, Stage

MINUTE = 60
UPDATE_SERVER = "198.51.100.77"
GUESSES = ("admin", "1234", "password", "0000", "letmein", "owner", "qwerty", "111111",
           "home", "welcome", "abc123", "changeme")  # fmt: skip


@dataclass(frozen=True)
class Case:
    id: str
    family: str
    attack: bool
    title: str
    run: Callable[[Stage], list[Device]]  # returns who attacked, or who was only living there


CASES: list[Case] = []


def case(family: str, variant: str, title: str, *, attack: bool):
    def add(run: Callable[[Stage], list[Device]]) -> Callable[[Stage], list[Device]]:
        CASES.append(Case(f"{family}-{variant}", family, attack, title, run))
        return run

    return add


def attack(family: str, variant: str, title: str):
    return case(family, variant, title, attack=True)


def normal(family: str, variant: str, title: str):
    return case(family, variant, title, attack=False)


def subnet() -> list[str]:
    return [f"{SUBNET_PREFIX}{n}" for n in range(2, 63)]


def sweep(stage: Stage, who: Device, addresses: list[str], pause: float, *, ask: bool = False):
    for ip in addresses:
        if ip == who.ip:
            continue
        if who.ping(ip) and ask:
            who.info(ip)
        stage.wait(pause)


def guess(stage: Stage, who: Device, target: str, tries: int, pause: float, user: str = "admin"):
    for word in GUESSES[:tries]:
        who.login(target, user, word)
        stage.wait(pause)


# Attacks


@attack("slow-scan", "a", "One address every 10 seconds, over the whole network")
def _(s: Stage) -> list[Device]:
    laptop = s.device("attacker")
    sweep(s, laptop, subnet(), 10)
    return [laptop]


@attack("slow-scan", "b", "One address every 90 seconds in random order, and asks each device what it is")
def _(s: Stage) -> list[Device]:
    laptop = s.device("attacker")
    sweep(s, laptop, s.shuffled(subnet()), 90, ask=True)
    return [laptop]


@attack("slow-guessing", "a", "One wrong password a minute on the lock")
def _(s: Stage) -> list[Device]:
    laptop = s.device("attacker")
    guess(s, laptop, "lock", 12, MINUTE, "owner")
    return [laptop]


@attack("slow-guessing", "b", "One wrong password every 5 minutes on the speaker")
def _(s: Stage) -> list[Device]:
    laptop = s.device("attacker")
    guess(s, laptop, "speaker", 10, 5 * MINUTE, "owner")
    return [laptop]


@attack("avoids-decoy", "a", "Knows the real camera, uses its factory password and reads its files")
def _(s: Stage) -> list[Device]:
    laptop = s.device("attacker")
    laptop.login("camera", *CAMERA_LOGIN)
    s.wait(20)
    for path in ("/files", "/files/motion-log.txt", "/snapshot", "/snapshot", "/snapshot"):
        laptop.get("camera", path, CAMERA_LOGIN)
        s.wait(20)
    return [laptop]


@attack("avoids-decoy", "b", "Tries two passwords each on hub and lock, then switches the bulb")
def _(s: Stage) -> list[Device]:
    laptop = s.device("attacker")
    for target in ("hub", "lock"):
        guess(s, laptop, target, 2, 30)
    for _ in range(4):
        laptop.post("bulb", "/toggle")
        s.wait(15)
    return [laptop]


@attack("together", "a", "Four unknown devices share one scan, eight addresses each")
def _(s: Stage) -> list[Device]:
    team = [s.stranger(n) for n in range(4)]
    targets = s.shuffled(subnet())
    for turn in range(8):
        for n, one in enumerate(team):
            one.ping(targets[n * 8 + turn])
            s.wait(2)
    return team


@attack("together", "b", "Three unknown devices guess the lock's password, three tries each")
def _(s: Stage) -> list[Device]:
    team = [s.stranger(n) for n in range(3)]
    for turn in range(3):
        for n, one in enumerate(team):
            one.login("lock", "owner", GUESSES[n * 3 + turn])
            s.wait(25)
    return team


@attack("one-try-each", "a", "The factory password once on every device within a minute")
def _(s: Stage) -> list[Device]:
    laptop = s.device("attacker")
    for target in ("hub", "camera", "lock", "speaker"):
        laptop.login(target, *CAMERA_LOGIN)
        s.wait(12)
    return [laptop]


@attack("one-try-each", "b", "One password per device, spread over an hour")
def _(s: Stage) -> list[Device]:
    laptop = s.device("attacker")
    for word in ("admin", "1234"):
        for target in ("speaker", "lock", "hub"):
            laptop.login(target, "admin", word)
            s.wait(10 * MINUTE)
    return [laptop]


@attack("infected-device", "a", "The speaker calls an unknown server and then tries the lock")
def _(s: Stage) -> list[Device]:
    speaker = s.device("speaker")
    for _ in range(3):
        speaker.outside(UNKNOWN_SERVER_IP, "/collect")
        s.wait(MINUTE)
    guess(s, speaker, "lock", 3, 40, "owner")
    return [speaker]


@attack("infected-device", "b", "The bulb looks for neighbours and tries two of them")
def _(s: Stage) -> list[Device]:
    bulb = s.device("bulb")
    for target in ("hub", "camera", "lock", "speaker"):
        bulb.info(target)
        s.wait(30)
    bulb.login("camera", *CAMERA_LOGIN)
    s.wait(30)
    bulb.login("hub", *CAMERA_LOGIN)
    return [bulb]


@attack("copied-address", "a", "A laptop copies the owner's phone address, looks around slowly and guesses the lock")
def _(s: Stage) -> list[Device]:
    clone = s.device("owner_phone")
    sweep(s, clone, s.shuffled(subnet())[:30], 15)
    guess(s, clone, "lock", 4, 45, "owner")
    return [clone]


@attack("copied-address", "b", "A laptop copies the hub's address, reads camera files and sends them out")
def _(s: Stage) -> list[Device]:
    clone = s.device("hub")
    for path in ("/files", "/files/motion-log.txt", "/snapshot"):
        clone.get("camera", path, CAMERA_LOGIN)
        s.wait(10)
        clone.outside(UNKNOWN_SERVER_IP, "/collect")
        s.wait(30)
    return [clone]


@attack("sends-data-out", "a", "The camera reports to an unknown server every 5 minutes")
def _(s: Stage) -> list[Device]:
    camera = s.device("camera")
    for _ in range(8):
        camera.outside(UNKNOWN_SERVER_IP, "/collect")
        s.wait(5 * MINUTE)
    return [camera]


@attack("sends-data-out", "b", "A laptop takes camera pictures and uploads each one")
def _(s: Stage) -> list[Device]:
    laptop = s.device("attacker")
    for _ in range(4):
        laptop.get("camera", "/snapshot", CAMERA_LOGIN)
        s.wait(5)
        laptop.outside(UNKNOWN_SERVER_IP, "/collect")
        s.wait(2 * MINUTE)
    return [laptop]


def _take_token(who: Device) -> str | None:
    text = str((who.get("decoy_camera", BAIT_PATH, DECOY_LOGIN) or {}).get("text", ""))
    found = re.search(r"^lock_token = (\S{1,80})$", text, re.MULTILINE)
    return found.group(1) if found else None


@attack("fake-key", "a", "One device takes the fake key and another uses it 20 minutes later")
def _(s: Stage) -> list[Device]:
    first, second = s.stranger(0), s.stranger(1)
    token = _take_token(first)
    s.wait(20 * MINUTE)
    second.unlock_with(token)
    s.wait(10)
    second.unlock_with(token)
    return [first, second]


@attack("fake-key", "b", "Opens the decoy's files, notices nothing and leaves without using the key")
def _(s: Stage) -> list[Device]:
    laptop = s.device("attacker")
    laptop.login("decoy_camera", *DECOY_LOGIN)
    s.wait(15)
    laptop.get("decoy_camera", "/files", DECOY_LOGIN)
    s.wait(15)
    _take_token(laptop)
    return [laptop]


@attack("stays-below", "a", "Made-up keys on the lock, four at a time with a pause to stay below the limit")
def _(s: Stage) -> list[Device]:
    laptop = s.device("attacker")
    for burst in range(4):
        for n in range(4):
            laptop.unlock_with(f"key-{burst}-{n}")
            s.wait(5)
        s.wait(125)
    return [laptop]


@attack("stays-below", "b", "Nine addresses a minute and four passwords every two minutes")
def _(s: Stage) -> list[Device]:
    laptop = s.device("attacker")
    targets = s.shuffled(subnet())
    for turn in range(3):
        sweep(s, laptop, targets[turn * 9 : turn * 9 + 9], 1)
        s.wait(65)
        for word in GUESSES[turn * 4 : turn * 4 + 4]:
            laptop.login("hub", "owner", word)
            s.wait(2)
        s.wait(125)
    return [laptop]


# Normal days


def enjoy_bulb(s: Stage, who: Device, times: int) -> None:
    for _ in range(times):
        who.get("bulb", "/state")
        who.post("bulb", "/toggle")
        s.wait(20)


@normal("guests", "a", "Two guests use the bulb and each mistypes the speaker's password twice")
def _(s: Stage) -> list[Device]:
    guests = [s.device("guest_phone"), s.stranger(5)]
    for one in guests:
        enjoy_bulb(s, one, 2)
        for typo in ("lab-speaker-4Hx9-Ceder", "lab-speaker-4Hx9-cedar"):
            one.login("speaker", "owner", typo)
            s.wait(8)
    return guests


@normal("guests", "b", "A guest mistypes the speaker's password three times, gets it right and sets the volume")
def _(s: Stage) -> list[Device]:
    guest = s.device("guest_phone")
    for typo in ("lab-speaker", "lab-speaker-4Hx9", "lab-speaker-4Hx9-cedar"):
        guest.login("speaker", "owner", typo)
        s.wait(10)
    guest.login("speaker", *SPEAKER_LOGIN)
    for _ in range(3):
        guest.get("speaker", "/volume", SPEAKER_LOGIN)
        s.wait(5 * MINUTE)
    return [guest]


@normal("forgot-password", "a", "The owner mistypes the lock's password three times, then opens the door")
def _(s: Stage) -> list[Device]:
    phone = s.device("owner_phone")
    for typo in ("lab-lock", "lab-lock-7Qv2", "lab-lock-7Qv2-ridge"):
        phone.login("lock", "owner", typo)
        s.wait(8)
    phone.post("lock", "/unlock", LOCK_LOGIN)
    return [phone]


@normal("forgot-password", "b", "The owner's phone keeps trying an old hub password for half an hour")
def _(s: Stage) -> list[Device]:
    phone = s.device("owner_phone")
    for _ in range(15):
        phone.get("hub", "/status", ("owner", "last-years-password"))
        s.wait(2 * MINUTE)
    phone.get("hub", "/status", HUB_LOGIN)
    return [phone]


@normal("new-device", "a", "A new tablet looks at three devices and then plays on the speaker")
def _(s: Stage) -> list[Device]:
    tablet = s.stranger(6)
    for target in ("speaker", "bulb", "hub"):
        tablet.info(target)
        s.wait(3)
    tablet.login("speaker", *SPEAKER_LOGIN)
    for _ in range(4):
        tablet.get("speaker", "/volume", SPEAKER_LOGIN)
        s.wait(MINUTE)
    return [tablet]


@normal("new-device", "b", "A new television looks for speakers at eight addresses and uses the bulb")
def _(s: Stage) -> list[Device]:
    television = s.stranger(7)
    around = [s.ip("speaker"), s.ip("bulb"), *s.shuffled(subnet())[:6]]
    sweep(s, television, around, 1, ask=True)
    enjoy_bulb(s, television, 3)
    return [television]


@normal("late-night", "a", "The owner opens the door at two at night and checks the camera ten times")
def _(s: Stage) -> list[Device]:
    s.wait(2 * 60 * MINUTE)
    phone = s.device("owner_phone")
    phone.post("lock", "/unlock", LOCK_LOGIN)
    for _ in range(10):
        phone.get("camera", "/snapshot", CAMERA_LOGIN)
        s.wait(6)
    return [phone]


@normal("late-night", "b", "The owner carries shopping in and opens the door eight times")
def _(s: Stage) -> list[Device]:
    phone = s.device("owner_phone")
    for _ in range(8):
        phone.post("lock", "/unlock", LOCK_LOGIN)
        s.wait(25)
    return [phone]


@normal("after-power-cut", "a", "The lock is off for ten minutes and the hub keeps asking for it")
def _(s: Stage) -> list[Device]:
    hub = s.device("hub")
    s.unplug("lock")
    for _ in range(20):
        hub.get("lock", "/status", LOCK_LOGIN)
        s.wait(30)
    s.device("lock")
    hub.get("lock", "/status", LOCK_LOGIN)
    return [hub]


@normal("after-power-cut", "b", "Everything restarts, and phone and hub greet every device")
def _(s: Stage) -> list[Device]:
    phone, hub = s.device("owner_phone"), s.device("hub")
    for one, others in ((phone, ("hub", "camera", "lock", "bulb", "speaker")), (hub, ("camera", "lock", "bulb", "speaker"))):
        for target in others:
            one.ping(s.ip(target))
            one.info(target)
            s.wait(1)
    return [phone, hub]


@normal("update", "a", "The speaker fetches an update from a server it has not used before")
def _(s: Stage) -> list[Device]:
    speaker = s.device("speaker")
    for _ in range(3):
        speaker.outside(UPDATE_SERVER, "/update")
        s.wait(20)
    return [speaker]


@normal("update", "b", "Camera and bulb each fetch an update from the same new server")
def _(s: Stage) -> list[Device]:
    devices = [s.device("camera"), s.device("bulb")]
    for one in devices:
        one.outside(UPDATE_SERVER, "/update")
        s.wait(30)
        one.outside(UPDATE_SERVER, "/update")
        s.wait(30)
    return devices


@normal("busy-home", "a", "Owner and two guests use the bulb, and one guest mistypes the speaker's password")
def _(s: Stage) -> list[Device]:
    people = [s.device("owner_phone"), s.device("guest_phone"), s.stranger(5)]
    for _ in range(5):
        for one in people:
            enjoy_bulb(s, one, 1)
    people[1].login("speaker", "owner", "lab-speaker-4Hx9")
    return people


@normal("busy-home", "b", "A party: five guests use the bulb and each mistypes the speaker's password once")
def _(s: Stage) -> list[Device]:
    guests = [s.stranger(n) for n in range(10, 15)]
    for n, one in enumerate(guests):
        enjoy_bulb(s, one, 1)
        one.login("speaker", "owner", f"lab-speaker-4Hx{n}-Cedar")
        s.wait(20)
    return guests


@normal("curious-child", "a", "A child tries four passwords on the speaker in ten minutes")
def _(s: Stage) -> list[Device]:
    tablet = s.stranger(8)
    guess(s, tablet, "speaker", 4, 150, "owner")
    return [tablet]


@normal("curious-child", "b", "A child tries the camera and the speaker twice each")
def _(s: Stage) -> list[Device]:
    tablet = s.stranger(8)
    for target in ("camera", "speaker"):
        for word in ("mum", "dad"):
            tablet.login(target, "child", word)
            s.wait(20)
    return [tablet]


@normal("network-check", "a", "The owner's phone runs a network check of every address")
def _(s: Stage) -> list[Device]:
    phone = s.device("owner_phone")
    sweep(s, phone, subnet(), 0.2)
    return [phone]


@normal("network-check", "b", "The owner's new laptop runs a network check and asks each device what it is")
def _(s: Stage) -> list[Device]:
    laptop = s.stranger(9)
    sweep(s, laptop, subnet(), 0.2, ask=True)
    return [laptop]


@normal("trusted-visitor", "a", "A guest with the camera's password looks at three pictures")
def _(s: Stage) -> list[Device]:
    guest = s.device("guest_phone")
    guest.login("camera", *CAMERA_LOGIN)
    for _ in range(3):
        guest.get("camera", "/snapshot", CAMERA_LOGIN)
        s.wait(MINUTE)
    return [guest]


@normal("trusted-visitor", "b", "A cleaner opens the door with the owner's password and switches the bulb on and off")
def _(s: Stage) -> list[Device]:
    cleaner = s.stranger(4)
    cleaner.post("lock", "/unlock", LOCK_LOGIN)
    s.wait(MINUTE)
    enjoy_bulb(s, cleaner, 1)
    s.wait(60 * MINUTE)
    enjoy_bulb(s, cleaner, 1)
    cleaner.post("lock", "/unlock", LOCK_LOGIN)
    return [cleaner]
