"""Settings, read from the environment once at startup."""

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    db_path: str = "sentinel.db"
    allowed_origins: tuple[str, ...] = ("http://localhost:3000",)
    # Header the host's proxy always overwrites with the visitor's address.
    # Leave empty when nothing sits in front, or visitors could forge it.
    client_ip_header: str = ""

    idle_seconds: int = 30 * 60
    max_age_seconds: int = 2 * 60 * 60
    active_seconds: int = 30
    evictable_after_seconds: int = 5 * 60
    max_labs: int = 100
    # Generous, because a whole venue can share one public address.
    max_labs_per_client: int = 40

    new_labs_per_minute: int = 20
    # Requests without a valid lab. Visitors with a lab use the lab's own limit,
    # so a stranger on the same Wi-Fi cannot lock them out.
    anonymous_per_minute_per_client: int = 300
    requests_per_minute_per_lab: int = 90
    scans_per_minute_per_lab: int = 10
    # Costly requests, limited per address across all of its labs.
    scans_per_minute_per_client: int = 60
    full_reads_per_minute_per_client: int = 200
    # Attacker steps and scenarios.
    actions_per_minute_per_lab: int = 20
    actions_per_minute_per_client: int = 120

    traffic_every_seconds: float = 4.0


def settings_from_env() -> Settings:
    origins = os.environ.get("ALLOWED_ORIGINS", "http://localhost:3000")
    parsed = tuple(o.strip().rstrip("/") for o in origins.split(",") if o.strip())
    if not parsed or "*" in parsed:
        raise RuntimeError("ALLOWED_ORIGINS must list exact site addresses")
    return Settings(
        db_path=os.environ.get("SENTINEL_DB", "sentinel.db"),
        allowed_origins=parsed,
        client_ip_header=os.environ.get("CLIENT_IP_HEADER", ""),
    )
