"""The entrance for real computers on the network.

It turns a request that arrives on a socket into a call of the existing gateway.
It has no rules of its own: the gateway decides, the detector scores.

Port 8000+N stands for home address 10.20.0.N, so trying many ports is the same
as searching the home. The sender is the address of the socket. Nothing a
request says about its sender is used.

Everything runs on the server's one event loop. Waiting for a slow sender
happens here, and the call into the engine has no awaits, so two requests can
never be inside the engine at once and a slow one never holds it up.
"""

import argparse
import asyncio
import base64
import html
import ipaddress
import json
import logging
import resource
import signal
import sys
import tempfile
from collections import Counter
from contextlib import suppress
from typing import Any, NamedTuple
from urllib.parse import parse_qs

import h11
import uvicorn

from .config import Settings
from .home import LIVE_PLACES
from .limits import RateLimiter
from .network import SUBNET_PREFIX, Request, Response
from .views import CAMERA_PAGE, JPEG, decoy_room, real_room, stream_frame
from .webcam import Webcam
from .sessions import Lab, LabManager, World

log = logging.getLogger("sentinel")

FIRST, LAST = 2, 63  # ports 8002 to 8063
MAX_HEAD_BYTES = 8192
MAX_BODY_BYTES = 2048
MAX_PATH, MAX_METHOD = 200, 10
MAX_CREDENTIAL = 100  # a login field or a key, longer than any real one here
MAX_OPEN_CONNECTIONS = 200
REFUSED_KEPT = 10
STREAM_PATH = "/stream"  # the camera page points its <img> here for smooth video
STREAM_FPS = 15


class Served(NamedTuple):
    status: int
    content_type: str
    body: bytes
    server: str | None


class LiveEntrance:
    def __init__(self, labs: LabManager, config: Settings, limiter: RateLimiter) -> None:
        self._labs = labs
        self._config = config
        self._limiter = limiter
        self._token = ""
        self._world: World | None = None
        self._places: dict[str, str] = {}  # real address -> place in the home
        self._refused: dict[str, None] = {}  # real addresses that got no place, oldest first
        self._open: Counter[str] = Counter()
        self._webcam = Webcam()
        self._servers: list[asyncio.Server] = []

    # The one home

    def session(self) -> tuple[str, Lab]:
        lab = self._labs.get(self._token)
        if lab is None:
            self._token, lab = self._labs.create("live")
        if lab.world is not self._world:
            # A new or reset home knows nobody yet.
            self._world, self._places, self._refused = lab.world, {}, {}
        return self._token, lab

    def add_to(self, state: dict[str, Any], lab: Lab) -> dict[str, Any]:
        """What the dashboard shows about the real network."""
        self.session()  # after a reset, the old senders must be gone at once
        real = {place: ip for ip, place in self._places.items()}
        octet = int(lab.home.ip("camera").rpartition(".")[2])
        port = self._config.live_port_base + octet
        return {
            **state,
            "home": [{**d, "real_ip": real.get(d["key"])} for d in state["home"]],
            "live": {
                "address": f"http://{self._config.live_address}:{port}",
                "port_base": self._config.live_port_base,
                "refused": list(self._refused),
                "camera": {"status": self._webcam.state},
            },
        }

    def _place_for(self, real_ip: str) -> str | None:
        if real_ip not in self._places:
            free = [p for p in LIVE_PLACES if p not in self._places.values()]
            if not free:
                self._refused[real_ip] = None
                while len(self._refused) > REFUSED_KEPT:
                    del self._refused[next(iter(self._refused))]
                return None
            self._places[real_ip] = free[0]
        return self._places[real_ip]

    def set_camera(self, on: bool) -> None:
        """The owner turns the real webcam on or off. Live mode only."""
        self._webcam.turn(on)

    def _camera_role(self, lab: Lab, dst_ip: str, diverted: bool) -> str | None:
        """"real", "decoy", or None for an address that is not a camera."""
        if dst_ip == lab.home.ip("decoy_camera"):
            return "decoy"
        if dst_ip == lab.home.ip("camera"):
            return "decoy" if diverted else "real"
        return None

    def serve(self, real_ip: str, port: int, request: Request, wants_page: bool) -> Served | None:
        """The whole answer to one real request, or None to send nothing at all."""
        limit = self._config.live_requests_per_minute_per_sender
        if not self._limiter.allow(f"live:{real_ip}", limit):
            return None
        _, lab = self.session()
        place = self._place_for(real_ip)
        if place is None:
            return None
        dst_ip = f"{SUBNET_PREFIX}{port - self._config.live_port_base}"
        reply = self._labs.carry_live(lab, place, dst_ip, request)
        response = reply.response
        if response is None:
            return None  # blocked, or nobody there: not one byte goes back
        role = self._camera_role(lab, dst_ip, lab.world.diverted.get(reply.seq) is not None)
        if role and request.path == "/snapshot" and request.method in ("GET", "HEAD"):
            if response.status != 200:
                return Served(response.status, "application/json", b"{}", response.server)
            ctype, body = decoy_room() if role == "decoy" else real_room(self._webcam)
            return Served(200, ctype, body, response.server)
        if role and request.path == "/" and wants_page:
            return Served(200, "text/html; charset=utf-8", CAMERA_PAGE.encode(), response.server)
        if wants_page:
            return Served(response.status, "text/html; charset=utf-8", _page(response).encode(), response.server)
        return Served(response.status, "application/json", json.dumps(dict(response.body)).encode(), response.server)

    def answer(self, real_ip: str, port: int, request: Request) -> Response | None:
        """What the gateway let through as an answer. None means: say nothing at all."""
        limit = self._config.live_requests_per_minute_per_sender
        if not self._limiter.allow(f"live:{real_ip}", limit):
            return None
        _, lab = self.session()
        place = self._place_for(real_ip)
        if place is None:
            return None
        dst_ip = f"{SUBNET_PREFIX}{port - self._config.live_port_base}"
        return self._labs.carry_live(lab, place, dst_ip, request).response

    # The smooth video stream

    async def _stream(self, writer: asyncio.StreamWriter, real_ip: str, port: int, request: Request) -> None:
        """A long request that sends the camera as MJPEG. Gated once, then re-checked per frame."""
        if not self._limiter.allow(f"live:{real_ip}", self._config.live_requests_per_minute_per_sender):
            return
        _, lab = self.session()
        place = self._place_for(real_ip)
        if place is None:
            return
        dst_ip = f"{SUBNET_PREFIX}{port - self._config.live_port_base}"
        if self._camera_role(lab, dst_ip, False) is None:
            writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        # Open the stream through the gateway as one snapshot: it is recorded once, it
        # enforces the login, and it decides allow / divert / block for the opening.
        opener = Request("GET", "/snapshot", request.username, request.password, request.token)
        response = self._labs.carry_live(lab, place, dst_ip, opener).response
        if response is None or response.status == 401:
            return  # blocked, nobody there, or a bad login: not one byte of video
        await self._pump(writer, lab, lab.home.ip(place), dst_ip)

    async def _pump(self, writer: asyncio.StreamWriter, lab: Lab, place_ip: str, dst_ip: str) -> None:
        """Frame after frame, re-reading the standing policy each time and recording nothing."""
        head = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: multipart/x-mixed-replace; boundary=frame\r\n"
            "Cache-Control: no-store\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "Content-Security-Policy: default-src 'none'\r\n"
            "Connection: close\r\n\r\n"
        )
        writer.write(head.encode())
        defence = lab.world.defence
        camera_ip, decoy_ip = lab.home.ip("camera"), lab.home.ip("decoy_camera")
        while not writer.is_closing():
            kind = defence.policy_state().get(place_ip, (None,))[0]
            if kind == "block":
                return  # the gateway is blocking this computer now: the stream stops
            diverted = kind == "divert" and dst_ip == camera_ip
            role = "decoy" if diverted or dst_ip == decoy_ip else "real"
            frame = stream_frame(role, self._webcam)
            part = b"--frame\r\nContent-Type: image/jpeg\r\nContent-Length: %d\r\n\r\n%s\r\n" % (
                len(frame), frame,
            )
            writer.write(part)
            async with asyncio.timeout(self._config.live_seconds_per_request):
                await writer.drain()
            await asyncio.sleep(1 / STREAM_FPS)

    # Sockets

    async def start(self) -> None:
        self.session()
        base = self._config.live_port_base
        try:
            for port in range(base + FIRST, base + LAST + 1):
                self._servers.append(
                    await asyncio.start_server(
                        self._serve, self._config.live_address, port, backlog=16
                    )
                )
        except OSError:
            await self.close()
            raise

    async def close(self) -> None:
        self._webcam.close()
        for server in self._servers:
            server.close()
            server.close_clients()
        self._servers = []

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """One request per connection. Whatever goes wrong, only this connection ends."""
        sender = "unknown"
        counted = False
        try:
            sender = writer.get_extra_info("peername")[0]
            if (
                self._open[sender] >= self._config.live_connections_per_sender
                or self._open.total() >= MAX_OPEN_CONNECTIONS
            ):
                return
            self._open[sender] += 1
            counted = True
            port = writer.get_extra_info("sockname")[1]
            async with asyncio.timeout(self._config.live_seconds_per_request):
                conn = h11.Connection(h11.SERVER, max_incomplete_event_size=MAX_HEAD_BYTES)
                read = await _read_request(conn, reader)
            if read is None:
                return
            request, wants_page = read
            if request.path == STREAM_PATH and request.method == "GET":
                await self._stream(writer, sender, port, request)
                return
            served = self.serve(sender, port, request, wants_page)
            if served is None:
                return  # blocked, or nobody there: not one byte goes back
            writer.write(_to_bytes(conn, request.method, served))
            async with asyncio.timeout(self._config.live_seconds_per_request):
                await writer.drain()
        except (TimeoutError, OSError, h11.RemoteProtocolError):
            pass  # slow, gone, or not HTTP
        except Exception:
            log.exception("a live request failed")
        finally:
            if counted:
                self._open[sender] -= 1
                if not self._open[sender]:
                    del self._open[sender]
            with suppress(OSError):
                writer.close()


async def _read_request(
    conn: h11.Connection, reader: asyncio.StreamReader
) -> tuple[Request, bool] | None:
    """The request and whether a browser asks. None when it is not one we pass on."""
    head: h11.Request | None = None
    size = 0
    while True:
        event = conn.next_event()
        if event is h11.NEED_DATA:
            conn.receive_data(await reader.read(4096))
        elif isinstance(event, h11.Request):
            head = event
        elif isinstance(event, h11.Data):
            size += len(event.data)
            if size > MAX_BODY_BYTES:
                return None
        elif isinstance(event, h11.EndOfMessage) and head:
            break
        else:
            return None  # the sender closed the connection
    method = head.method.decode("ascii")
    path, _, query = head.target.decode("ascii").partition("?")
    if not path.startswith("/") or len(path) > MAX_PATH or len(method) > MAX_METHOD:
        return None
    accept = next((v for k, v in head.headers if k == b"accept"), b"")
    username, password, token = _credentials(head.headers)
    if username is None and query:
        # The <img> MJPEG stream cannot send an Authorization header, so the login
        # (the factory default being shown off) rides in ?k=base64(user:pass).
        username, password = _query_credentials(query) or (username, password)
    return Request(method, path, username, password, token), b"text/html" in accept


def _header(headers: list[tuple[bytes, bytes]], name: bytes) -> bytes:
    return next((v for k, v in headers if k.lower() == name), b"")


def _query_credentials(query: str) -> tuple[str, str] | None:
    """A login from ?k=base64(user:pass), for the stream's <img> that cannot set a header."""
    values = parse_qs(query, keep_blank_values=False)
    k = (values.get("k") or [""])[0]
    if not k or len(k) > 4 * MAX_CREDENTIAL:
        return None
    try:
        raw = base64.b64decode(k, validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    username, _, password = raw.partition(":")
    return username[:MAX_CREDENTIAL], password[:MAX_CREDENTIAL]


def _credentials(
    headers: list[tuple[bytes, bytes]],
) -> tuple[str | None, str | None, str | None]:
    """A login from Basic auth and a key from the X-Key header. Nothing else is read.

    The sender states its own login and key, exactly as a device on a real network
    would. The gateway still stamps who sent it, so this cannot change that.
    """
    username = password = token = None
    auth = _header(headers, b"authorization")
    if auth[:6].lower() == b"basic ":
        try:
            raw = base64.b64decode(auth[6:], validate=True).decode("utf-8")
            username, _, password = raw.partition(":")
            username, password = username[:MAX_CREDENTIAL], password[:MAX_CREDENTIAL]
        except (ValueError, UnicodeDecodeError):
            pass
    if key := _header(headers, b"x-key"):
        with suppress(UnicodeDecodeError):
            token = key.decode("ascii")[:MAX_CREDENTIAL]
    return username, password, token


def _csp(content_type: str) -> str:
    if content_type.startswith("text/html"):
        # The camera page loads its own picture and runs its own small script.
        return ("default-src 'none'; img-src 'self' blob: data:; script-src 'unsafe-inline';"
                " style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'")
    return "default-src 'none'"


def _to_bytes(conn: h11.Connection, method: str, served: Served) -> bytes:
    headers = [
        ("Content-Type", served.content_type),
        ("Content-Length", str(len(served.body))),
        ("Cache-Control", "no-store"),
        ("X-Content-Type-Options", "nosniff"),
        ("Content-Security-Policy", _csp(served.content_type)),
        ("Connection", "close"),
    ]
    if served.server:
        headers.append(("Server", served.server))
    out = conn.send(h11.Response(status_code=served.status, headers=headers)) or b""
    if method != "HEAD":
        out += conn.send(h11.Data(data=served.body)) or b""
    return out


def _page(response: Response) -> str:
    """The same plain page for every device, so it does not tell the decoy apart."""
    name = html.escape(str(response.body.get("model") or response.server or "Device"))
    kind = html.escape(str(response.body.get("type") or ""))
    text = "It works. This page came from the Mac." if response.status == 200 else (
        "This device needs a login." if response.status == 401 else "There is no such page."
    )
    return (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width">'
        # Without this, the browser would send a second request for an icon.
        f'<link rel="icon" href="data:,"><title>{name}</title>'
        "<style>body{font:20px/1.5 system-ui,sans-serif;margin:12vh auto;max-width:32em;"
        "padding:0 20px;color:#12232e;background:#e8edf0}h1{font-size:44px;margin:0}</style>"
        f"</head><body><h1>{name}</h1><p>{kind}</p><p><strong>{text}</strong></p></body></html>"
    )


def live_settings(address: str, db_path: str, **changes: Any) -> Settings:
    day = 24 * 60 * 60
    values: dict[str, Any] = {
        "db_path": db_path,
        "allowed_origins": ("http://localhost:3000", "http://127.0.0.1:3000"),
        "live_address": address,
        "background_traffic": False,
        "llm_provider": "none",
        "idle_seconds": day,
        "max_age_seconds": day,
        "requests_per_minute_per_lab": 600,
        **changes,
    }
    return Settings(**values)


def private_address(text: str) -> str:
    """Only an address inside a home or phone network, never one the internet can reach."""
    address = ipaddress.IPv4Address(text)
    if not address.is_private or address.is_loopback or address.is_unspecified:
        raise ValueError(f"{text} is not an address on a home or phone network")
    return str(address)


def main() -> None:
    from .main import create_app  # here, because main.py imports this file

    parser = argparse.ArgumentParser(description="SENTINEL on a real network")
    parser.add_argument("--address", required=True, type=private_address)
    address = parser.parse_args().address
    # macOS allows only 256 open files by default, which one busy laptop could use up.
    _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    most = 4096 if hard == resource.RLIM_INFINITY else min(4096, hard)
    resource.setrlimit(resource.RLIMIT_NOFILE, (most, hard))
    # uvicorn repeats the stop signal at its end. Leaving normally deletes the records.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    with tempfile.TemporaryDirectory(prefix="sentinel-live-") as folder:
        app = create_app(live_settings(address, f"{folder}/live.db"))
        # The dashboard's side. Only this computer can reach it.
        uvicorn.run(app, host="127.0.0.1", port=8000, log_level="warning")


if __name__ == "__main__":
    main()
