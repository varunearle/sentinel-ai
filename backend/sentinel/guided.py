"""Starts SENTINEL's guided simulation on this computer.

The opposite of live mode: the in-browser demo with the guided tour and attack
buttons, no second laptop and no real network. Background household traffic runs
and the attack endpoints are open, exactly as on the public site, because there is
no live_address set (so no LiveEntrance starts). The dashboard and its API are bound
to this computer only. Run: python -m sentinel.guided
"""

import signal
import sys
import tempfile

import uvicorn

from .config import Settings
from .main import create_app


def guided_settings(db_path: str) -> Settings:
    # Only the database path and the local origins differ from the product's defaults,
    # so the simulation behaves exactly as it does on the public site. live_address
    # stays empty and background_traffic stays on: this is the simulation, never live.
    return Settings(
        db_path=db_path,
        allowed_origins=("http://localhost:3000", "http://127.0.0.1:3000"),
    )


def main() -> None:
    # uvicorn repeats the stop signal at its end. Leaving normally deletes the records.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    with tempfile.TemporaryDirectory(prefix="sentinel-guided-") as folder:
        app = create_app(guided_settings(f"{folder}/guided.db"))
        # The dashboard's side. Only this computer can reach it.
        uvicorn.run(app, host="127.0.0.1", port=8000, log_level="warning")


if __name__ == "__main__":
    main()
