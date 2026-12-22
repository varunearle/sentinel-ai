"""The real webcam, for live mode only.

One background thread keeps only the newest picture in memory. It starts when
the owner turns the camera on and stops when they turn it off. Nothing is written
to disk for longer than one capture, and nothing is sent anywhere except as the
answer to a request that already passed the gateway.

Capturing a frame needs a small external tool (imagesnap or ffmpeg). Without one,
or without camera permission, the state is "test" and a clearly labelled test
picture is shown instead. A camera is never pretended.
"""

import logging
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path

log = logging.getLogger("sentinel")

OFF, LIVE, TEST = "off", "live", "test"
CAPTURE_EVERY = 0.4  # seconds; the page asks about twice a second and gets the newest
STARTUP_GRACE = 6.0  # a first capture, with its permission prompt, may be slow
MAX_FRAME_BYTES = 2_000_000


def _imagesnap(tool: str, path: Path) -> list[str]:
    return [tool, "-w", "0.3", str(path)]


def _ffmpeg(tool: str, path: Path) -> list[str]:
    return [tool, "-nostdin", "-loglevel", "error", "-f", "avfoundation",
            "-framerate", "30", "-i", "0", "-frames:v", "1", "-y", str(path)]


def find_capturer() -> tuple[str, object] | None:
    """A (name, command-builder) for grabbing one JPEG, or None on this machine."""
    for name, build in (("imagesnap", _imagesnap), ("ffmpeg", _ffmpeg)):
        if tool := shutil.which(name):
            return tool, build
    return None


class Webcam:
    def __init__(self, capturer: tuple[str, object] | None | bool = None) -> None:
        # True/False force a capturer in tests; None looks for a real one.
        self._capturer = find_capturer() if capturer is None else (capturer or None)
        self._on = False
        self._working = False  # a real frame has been captured since turning on
        self._frame: bytes | None = None
        self._thread: threading.Thread | None = None

    @property
    def state(self) -> str:
        if not self._on:
            return OFF
        return LIVE if self._working and self._frame else TEST

    def frame(self) -> bytes | None:
        """The newest real JPEG, or None when there is no real picture to show."""
        return self._frame if self._on and self._working else None

    def turn(self, on: bool) -> None:
        if on == self._on:
            return
        self._on = on
        if on and self._capturer:
            self._working = False
            self._frame = None
            self._thread = threading.Thread(target=self._run, daemon=True)
            self._thread.start()
        elif not on:
            thread, self._thread = self._thread, None
            if thread:
                thread.join(timeout=2)
            self._frame = None
            self._working = False

    def close(self) -> None:
        self.turn(False)

    def _run(self) -> None:
        tool, build = self._capturer
        with tempfile.TemporaryDirectory(prefix="sentinel-cam-") as folder:
            path = Path(folder) / "frame.jpg"
            fails = 0
            while self._on:
                started = time.monotonic()
                data = self._capture_once(build(tool, path), path)
                if data is not None:
                    self._frame, self._working, fails = data, True, 0
                else:
                    fails += 1
                    if fails == 3 and not self._working:
                        # No camera or no permission. Stay on, but show the test picture.
                        log.warning("the webcam could not be read; showing a test picture")
                        self._capturer = None
                        return
                time.sleep(max(0.0, CAPTURE_EVERY - (time.monotonic() - started)))

    def _capture_once(self, command: list[str], path: Path) -> bytes | None:
        try:
            done = subprocess.run(command, capture_output=True, timeout=STARTUP_GRACE)
            if done.returncode != 0 or not path.exists():
                return None
            data = path.read_bytes()
            path.unlink(missing_ok=True)
            return data if 0 < len(data) <= MAX_FRAME_BYTES else None
        except (OSError, subprocess.TimeoutExpired):
            return None
