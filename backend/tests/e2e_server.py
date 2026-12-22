"""The real app for browser tests, with higher request limits and no AI key.

Everything else is the product's own setting. Run: python tests/e2e_server.py PORT ORIGIN
"""

import sys
import tempfile
from pathlib import Path

import uvicorn

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sentinel.config import Settings  # noqa: E402
from sentinel.main import create_app  # noqa: E402

if __name__ == "__main__":
    port, origin = int(sys.argv[1]), sys.argv[2]
    with tempfile.TemporaryDirectory() as folder:
        settings = Settings(
            db_path=f"{folder}/e2e.db",
            allowed_origins=(origin,),
            max_labs=2000,
            new_labs_per_minute=1000,
            max_labs_per_client=2000,
            anonymous_per_minute_per_client=5000,
            requests_per_minute_per_lab=1000,
            full_reads_per_minute_per_client=5000,
            actions_per_minute_per_lab=200,
            actions_per_minute_per_client=5000,
            actions_per_minute=5000,
        )
        uvicorn.run(create_app(settings), host="127.0.0.1", port=port, log_level="warning")
