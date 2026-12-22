"""The HTTP API. One process, one port."""

import asyncio
import ipaddress
import logging
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from enum import StrEnum
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException, Path, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .config import Settings, settings_from_env
from .defence import Conflict, NotFound
from .desk import Desk
from .home import LIVE_PLACES
from .limits import RateLimiter
from .live import LiveEntrance
from .llm import Investigator, build_investigator
from .network import SOURCE_TYPE
from .sessions import Lab, LabManager, LabsFull
from .store import Store

log = logging.getLogger("sentinel")
MAX_BODY_BYTES = 2048


class Connection(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    connected: bool


class CameraSwitch(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    on: bool


class Step(StrEnum):
    scan = "scan"
    password = "password"
    files = "files"
    token = "token"


class Scenario(StrEnum):
    guest = "guest"
    door = "door"
    outbound = "outbound"
    phone = "phone"


class Decision(StrEnum):
    approve = "approve"
    reject = "reject"
    undo = "undo"


def problem(status: int, code: str, message: str) -> HTTPException:
    return HTTPException(status, {"code": code, "message": message})


def create_app(
    settings: Settings | None = None, investigator: Investigator | None = None
) -> FastAPI:
    config = settings or settings_from_env()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        store = Store(config.db_path)
        ai, unavailable = (investigator, "") if investigator else build_investigator(config)
        desk = Desk(config, ai, unavailable, time.time)
        app.state.labs = LabManager(config, store, desk=desk)
        app.state.limiter = RateLimiter(asyncio.get_running_loop().time)
        if config.live_address:
            app.state.live = LiveEntrance(app.state.labs, config, app.state.limiter)
            await app.state.live.start()
        traffic = asyncio.create_task(_run_traffic(app, config))
        yield
        if app.state.live:
            await app.state.live.close()
        traffic.cancel()
        await asyncio.gather(traffic, return_exceptions=True)
        await desk.close()
        store.close()

    app = FastAPI(
        title="SENTINEL AI", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None
    )
    app.state.config = config
    app.state.live = None
    _add_error_handlers(app)
    _add_middleware(app, config)
    _add_routes(app, config)
    return app


async def _run_traffic(app: FastAPI, config: Settings) -> None:
    while True:
        await asyncio.sleep(config.traffic_every_seconds)
        try:
            app.state.labs.remove_expired()
            app.state.labs.run_traffic()
            app.state.limiter.forget_old()
            app.state.labs.forget_old()
        except Exception:
            log.exception("background traffic step failed")


# Request checks


def client_address(request: Request) -> str:
    header = request.app.state.config.client_ip_header
    forwarded = request.headers.get(header, "").strip()[:64] if header else ""
    address = forwarded or (request.client.host if request.client else "unknown")
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return address
    if parsed.version == 6 and not parsed.ipv4_mapped:
        # One IPv6 household or host usually controls a whole /64.
        return str(ipaddress.ip_network((parsed, 64), strict=False))
    return str(parsed.ipv4_mapped) if parsed.version == 6 else str(parsed)


def limit_or_refuse(request: Request, key: str, limit: int) -> None:
    if not request.app.state.limiter.allow(key, limit):
        raise problem(429, "too_many_requests", "Too many requests. Wait a minute and try again.")


def read_token(request: Request) -> str:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    return token if scheme.lower() == "bearer" and len(token) <= 100 else ""


async def current_lab(request: Request) -> Lab:
    config = request.app.state.config
    lab = request.app.state.labs.get(read_token(request))
    if lab is None:
        client = client_address(request)
        limit_or_refuse(request, f"anonymous:{client}", config.anonymous_per_minute_per_client)
        raise problem(401, "session_ended", "This lab session has ended. Start a new one.")
    limit_or_refuse(request, f"lab:{lab.id}", config.requests_per_minute_per_lab)
    return lab


CurrentLab = Annotated[Lab, Depends(current_lab)]
After = Annotated[int, Query(ge=0, le=10_000_000)]


def _add_routes(app: FastAPI, config: Settings) -> None:
    def _answer(lab: Lab, after: int) -> Response:
        """The lab's state, written out directly. It is plain data made by this server."""
        return JSONResponse(_state(lab, after))

    def _state(lab: Lab, after: int) -> dict[str, Any]:
        state = app.state.labs.state(lab, after)
        return app.state.live.add_to(state, lab) if app.state.live else state

    def only_simulated() -> None:
        if app.state.live:
            raise problem(409, "live_mode", "In live mode only real computers send requests.")

    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        return {"status": "ok", "source_type": SOURCE_TYPE, "version": config.version}

    @app.post("/api/session", status_code=201)
    async def create_session(request: Request) -> dict[str, Any]:
        client = client_address(request)
        if not app.state.limiter.allow(f"new:{client}", config.new_labs_per_minute):
            raise problem(429, "too_many_requests", "Too many new labs. Wait a minute.")
        if app.state.live:
            # One home on this computer, whichever browser window shows it.
            token, lab = app.state.live.session()
            return {"token": token, "state": _state(lab, 0)}
        try:
            token, lab = app.state.labs.create(client)
        except LabsFull:
            raise problem(503, "labs_full", "All labs are in use. Try again shortly.") from None
        return {"token": token, "state": _state(lab, 0)}

    @app.delete("/api/session", status_code=204)
    async def end_session(request: Request, _lab: CurrentLab) -> None:
        app.state.labs.delete(read_token(request))

    @app.post("/api/session/reset")
    async def reset_session(request: Request, lab: CurrentLab) -> Response:
        # A reset checks every device again, so it is limited like other costly requests.
        limit_or_refuse(request, f"resets:{lab.id}", config.actions_per_minute_per_lab)
        limit_or_refuse(request, f"resets-from:{lab.client}", config.resets_per_minute_per_client)
        app.state.labs.reset(lab)
        return _answer(lab, 0)

    @app.get("/api/state")
    async def read_state(
        request: Request, lab: CurrentLab, after: After = 0
    ) -> Response:
        if after == 0:
            limit_or_refuse(request, f"full:{lab.client}", config.full_reads_per_minute_per_client)
        return _answer(lab, after)

    @app.get("/api/events/{seq}")
    async def read_event(
        lab: CurrentLab, seq: Annotated[int, Path(ge=1, le=10_000_000)]
    ) -> dict[str, Any]:
        event = app.state.labs.event(lab, seq)
        if event is None:
            raise problem(404, "not_found", "That event is not in this lab.")
        return event

    @app.post("/api/scan")
    async def scan(request: Request, lab: CurrentLab, after: After = 0) -> Response:
        limit_or_refuse(request, f"scans:{lab.client}", config.scans_per_minute_per_client)
        if not app.state.limiter.allow(f"scan:{lab.id}", config.scans_per_minute_per_lab):
            raise problem(429, "too_many_scans", "Too many scans. Wait a minute and try again.")
        app.state.labs.check_devices(lab)
        return _answer(lab, after)

    def limit_actions(request: Request, lab: Lab) -> None:
        limit_or_refuse(request, f"actions:{lab.id}", config.actions_per_minute_per_lab)
        limit_or_refuse(
            request, f"actions-from:{lab.client}", config.actions_per_minute_per_client
        )
        limit_or_refuse(request, "actions", config.actions_per_minute)

    @app.post("/api/attack/{step}")
    async def attack(
        request: Request, lab: CurrentLab, step: Step, after: After = 0
    ) -> Response:
        only_simulated()
        limit_actions(request, lab)
        app.state.labs.attack(lab, step.value)
        return _answer(lab, after)

    @app.post("/api/scenario/{name}")
    async def scenario(
        request: Request, lab: CurrentLab, name: Scenario, after: After = 0
    ) -> Response:
        only_simulated()
        limit_actions(request, lab)
        app.state.labs.run_scenario(lab, name.value)
        return _answer(lab, after)

    @app.post("/api/actions/{action_id}/{decision}")
    async def decide(
        request: Request,
        lab: CurrentLab,
        action_id: Annotated[str, Path(pattern="^[0-9a-f]{16}$")],
        decision: Decision,
        after: After = 0,
    ) -> Response:
        # Counted apart, so attack steps of others on the same address cannot
        # stop an owner from approving, rejecting or undoing.
        limit_or_refuse(request, f"decisions:{lab.id}", config.actions_per_minute_per_lab)
        limit_or_refuse(
            request, f"decisions-from:{lab.client}", config.actions_per_minute_per_client
        )
        try:
            app.state.labs.decide(lab, action_id, decision.value)
        except NotFound:
            raise problem(404, "not_found", "That action is not in this lab.") from None
        except Conflict as error:
            raise problem(409, "not_possible", str(error)) from None
        return _answer(lab, after)

    @app.post("/api/incidents/{number}/investigate")
    async def investigate(
        request: Request,
        lab: CurrentLab,
        number: Annotated[int, Path(ge=1, le=100_000)],
        after: After = 0,
    ) -> Response:
        limit_actions(request, lab)
        if not app.state.labs.investigate(lab, number):
            raise problem(404, "not_found", "There is no such incident to investigate.")
        return _answer(lab, after)

    @app.get("/api/audit")
    async def read_audit(request: Request, lab: CurrentLab) -> dict[str, Any]:
        limit_or_refuse(request, f"full:{lab.client}", config.full_reads_per_minute_per_client)
        return {"entries": app.state.labs.audit(lab)}

    @app.post("/api/home/{key}/connection")
    async def set_connection(
        lab: CurrentLab,
        key: Annotated[str, Path(max_length=30)],
        body: Connection,
        after: After = 0,
    ) -> Response:
        if key not in lab.home.hosts:
            raise problem(404, "not_found", "There is no such device in this home.")
        if key in LIVE_PLACES:
            only_simulated()
        app.state.labs.set_connected(lab, key, body.connected)
        return _answer(lab, after)

    @app.post("/api/live/camera")
    async def live_camera(lab: CurrentLab, body: CameraSwitch, after: After = 0) -> Response:
        if not app.state.live:
            raise problem(409, "not_live", "The camera control is only in live mode.")
        app.state.live.set_camera(body.on)
        return _answer(lab, after)


def _add_middleware(app: FastAPI, config: Settings) -> None:
    @app.middleware("http")
    async def guard(request: Request, call_next: Any) -> Any:
        length = request.headers.get("content-length", "0")
        too_big = not length.isdecimal() or int(length) > MAX_BODY_BYTES
        if too_big or "transfer-encoding" in request.headers:
            return _error(413, "too_large", "The request is too large.")
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    if config.live_address:
        # The dashboard belongs to this computer alone, whatever name a web page uses for it.
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])

    # Added last, so it wraps everything and errors carry CORS headers too.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(config.allowed_origins),
        allow_methods=["GET", "POST", "DELETE"],
        allow_headers=["Authorization", "Content-Type"],
        max_age=600,
    )


def _error(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse({"error": {"code": code, "message": message}}, status)


def _add_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(StarletteHTTPException)
    async def http_error(_request: Request, exc: StarletteHTTPException) -> JSONResponse:
        if isinstance(exc.detail, dict):
            return _error(exc.status_code, exc.detail["code"], exc.detail["message"])
        return _error(exc.status_code, "http_error", str(exc.detail))

    @app.exception_handler(RequestValidationError)
    async def invalid(_request: Request, _exc: RequestValidationError) -> JSONResponse:
        return _error(422, "invalid_request", "The request is not valid.")
