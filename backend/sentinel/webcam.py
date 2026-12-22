"""The real webcam, for live mode only.

One background thread keeps only the newest picture in memory. It starts when
the owner turns the camera on and stops when they turn it off. Nothing is written
to disk for longer than one frame, and nothing is sent anywhere except as the
answer to a request that already passed the gateway.

Capturing needs a small external tool. imagesnap is used in time-lapse mode so
the camera stays open and the picture stays bright; a short warm-up gives the
first frame time to expose. ffmpeg is a fallback. Without a tool, or without
camera permission, the state is "test" and a clearly labelled test picture is
shown instead. Only a whole, real JPEG is ever treated as a picture, so a
half-written or failed capture becomes the test picture, never a blank.
"""

import logging
import shutil
import subprocess
import tempfile
import threading
from collections.abc import Callable
from pathlib import Path

log = logging.getLogger("sentinel")

OFF, LIVE, TEST = "off", "live", "test"
INTERVAL = 0.5  # seconds between frames; about twice a second
WARMUP = 1.2  # let auto-exposure settle before the first frame, or it comes out dark
STARTUP_GRACE = 8.0  # a first frame, with its permission prompt, may be slow
POLL = 0.15
MIN_FRAME_BYTES = 1500
MAX_FRAME_BYTES = 4_000_000

Deliver = Callable[[bytes], None]


def valid_jpeg(data: bytes) -> bool:
    """A whole JPEG, not a black square (handled by a warm camera) but a real file."""
    return MIN_FRAME_BYTES <= len(data) <= MAX_FRAME_BYTES and data[:2] == b"\xff\xd8" and data[-2:] == b"\xff\xd9"


class ImagesnapCapturer:
    """imagesnap -t keeps the camera open, so frames stay bright and come steadily."""

    def __init__(self, tool: str) -> None:
        self._tool = tool

    def capture(self, stop: threading.Event, deliver: Deliver) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-cam-") as folder:
            out = Path(folder) / "f.jpg"
            command = [self._tool, "-q", "-w", str(WARMUP), "-t", str(INTERVAL), str(out)]
            proc = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                while not stop.wait(POLL):
                    if proc.poll() is not None:
                        return  # the tool stopped: no camera, or no permission
                    self._newest(folder, deliver)
            finally:
                proc.terminate()
                try:
                    proc.wait(2)
                except subprocess.TimeoutExpired:
                    proc.kill()

    def _newest(self, folder: str, deliver: Deliver) -> None:
        files = sorted(Path(folder).glob("f-*.jpg"), key=lambda p: p.stat().st_mtime)
        if not files:
            return
        try:
            data = files[-1].read_bytes()
        except OSError:
            return
        if valid_jpeg(data):  # a frame half-written by the tool is skipped, not shown
            deliver(data)
        for old in files[:-1]:
            old.unlink(missing_ok=True)


class FfmpegCapturer:
    """A fallback. One frame at a time; slower to brighten than imagesnap."""

    def __init__(self, tool: str) -> None:
        self._tool = tool

    def capture(self, stop: threading.Event, deliver: Deliver) -> None:
        with tempfile.TemporaryDirectory(prefix="sentinel-cam-") as folder:
            out = Path(folder) / "f.jpg"
            command = [self._tool, "-nostdin", "-loglevel", "error", "-f", "avfoundation",
                       "-framerate", "30", "-i", "0", "-frames:v", "1", "-y", str(out)]
            while not stop.wait(0.0):
                out.unlink(missing_ok=True)
                try:
                    done = subprocess.run(command, capture_output=True, timeout=STARTUP_GRACE)
                except (OSError, subprocess.TimeoutExpired):
                    done = None
                if done is not None and done.returncode == 0 and out.exists():
                    data = out.read_bytes()
                    if valid_jpeg(data):
                        deliver(data)
                if stop.wait(INTERVAL):
                    return


def find_capturer() -> object | None:
    if tool := shutil.which("imagesnap"):
        return ImagesnapCapturer(tool)
    if tool := shutil.which("ffmpeg"):
        return FfmpegCapturer(tool)
    return None


class Webcam:
    def __init__(self, capturer: object | None | bool = None) -> None:
        # None auto-detects a real tool; False forces none; an object is used as given (tests).
        self._capturer = find_capturer() if capturer is None else (capturer or None)
        self._on = False
        self._working = False  # a real frame has arrived since turning on
        self._frame: bytes | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def state(self) -> str:
        if not self._on:
            return OFF
        return LIVE if self._working and self._frame else TEST

    def frame(self) -> bytes | None:
        return self._frame if self._on and self._working else None

    def turn(self, on: bool) -> None:
        if on == self._on:
            return
        self._on = on
        if on and self._capturer:
            self._working = False
            self._frame = None
            self._stop = threading.Event()
            self._thread = threading.Thread(target=self._run, daemon=True)
            self._thread.start()
        elif not on:
            self._stop.set()
            thread, self._thread = self._thread, None
            if thread:
                thread.join(timeout=STARTUP_GRACE + 2)
            self._frame = None
            self._working = False

    def close(self) -> None:
        self.turn(False)

    def _deliver(self, data: bytes) -> None:
        # Validated here too, so no capturer can ever push a blank or half-written frame.
        if valid_jpeg(data):
            self._frame, self._working = data, True

    def _run(self) -> None:
        try:
            self._capturer.capture(self._stop, self._deliver)
        except Exception:
            log.exception("the webcam capture failed; showing a test picture")
        # The loop ended. If no frame ever arrived, the state is already "test".
