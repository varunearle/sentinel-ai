"""Settings, read from the environment once at startup."""

import os
from dataclasses import dataclass, field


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
    # Generous, because a whole venue can share one public address: a class of 40 can
    # open the page together and some can reload. The price is that one stranger can
    # hold 60 of the 100 labs, but never all, and when labs run out the address
    # holding the most gives way first.
    max_labs_per_client: int = 60

    new_labs_per_minute: int = 60  # per address, about 1 s of work for this server
    # Requests without a valid lab. Visitors with a lab use the lab's own limit,
    # so a stranger on the same Wi-Fi cannot lock them out.
    anonymous_per_minute_per_client: int = 300
    requests_per_minute_per_lab: int = 90
    scans_per_minute_per_lab: int = 10
    # Costly requests, limited per address across all of its labs.
    scans_per_minute_per_client: int = 60
    full_reads_per_minute_per_client: int = 200
    resets_per_minute_per_client: int = 100
    # Attacker steps and scenarios.
    actions_per_minute_per_lab: int = 20
    # A class of 40 behind one address can still each run the whole demo in one minute.
    actions_per_minute_per_client: int = 200
    # Everybody together, so many addresses cannot use up a small server. One address
    # alone can never use all of it.
    actions_per_minute: int = 300

    traffic_every_seconds: float = 4.0
    # Off when real computers send the traffic, so nothing made up is mixed in.
    background_traffic: bool = True

    # Live mode: the address of this computer that other computers on the network
    # can reach. Empty means the simulation. It cannot be set from the environment,
    # so a public server can never be started in this mode by mistake.
    live_address: str = ""
    live_port_base: int = 8000  # port 8000+N stands for home address 10.20.0.N
    live_seconds_per_request: float = 5.0
    live_connections_per_sender: int = 8
    live_requests_per_minute_per_sender: int = 600

    # Which commit is running. The host sets it. Test evidence quotes it.
    version: str = "unknown"

    # Tests of detection alone turn this off. It cannot be set from outside.
    automatic_defence: bool = True
    # Tests that reuse a stolen token turn this off. It cannot be set from outside either.
    hide_tokens: bool = True

    # The optional AI investigator. Without a key the rule-based one is used.
    llm_provider: str = "anthropic"  # or "gemini", or "none"
    llm_model: str = ""  # empty means the provider's default in llm.py
    llm_api_key: str = field(default="", repr=False)
    llm_timeout_seconds: float = 45.0
    # The site is public, so the number of paid runs is limited at every level.
    llm_runs_at_once: int = 3
    llm_runs_per_hour_per_lab: int = 6
    llm_runs_per_hour_per_client: int = 30
    # Below the server's limit, so one visitor cannot use up the day for everyone.
    llm_runs_per_day_per_client: int = 25
    llm_runs_per_day: int = 100


KEY_NAMES = {"anthropic": "ANTHROPIC_API_KEY", "gemini": "GEMINI_API_KEY"}


def _llm_from_env() -> tuple[str, str]:
    """The chosen provider and its key. Without a choice, the first provider that has a key."""
    keys = {name: os.environ.get(variable, "").strip() for name, variable in KEY_NAMES.items()}
    provider = os.environ.get("LLM_PROVIDER", "").strip().lower()
    provider = provider or next((name for name, key in keys.items() if key), "anthropic")
    return provider, keys.get(provider, "")


def settings_from_env() -> Settings:
    provider, key = _llm_from_env()
    origins = os.environ.get("ALLOWED_ORIGINS", "http://localhost:3000")
    parsed = tuple(o.strip().rstrip("/") for o in origins.split(",") if o.strip())
    if not parsed or "*" in parsed:
        raise RuntimeError("ALLOWED_ORIGINS must list exact site addresses")
    return Settings(
        db_path=os.environ.get("SENTINEL_DB", "sentinel.db"),
        allowed_origins=parsed,
        client_ip_header=os.environ.get("CLIENT_IP_HEADER", ""),
        version=os.environ.get("RENDER_GIT_COMMIT", "")[:12] or "unknown",
        llm_provider=provider,
        llm_model=os.environ.get("LLM_MODEL", "").strip(),
        llm_api_key=key,
        llm_runs_per_day_per_client=int(
            os.environ.get("LLM_RUNS_PER_DAY_PER_CLIENT") or Settings.llm_runs_per_day_per_client
        ),
        llm_runs_per_day=int(os.environ.get("LLM_RUNS_PER_DAY") or Settings.llm_runs_per_day),
    )
