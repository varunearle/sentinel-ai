"""The real webcam, for live mode only.

One background thread keeps only the newest picture in memory. It starts when
the owner turns the camera on and stops when they turn it off. Nothing is written
to disk for longer than one frame, and nothing is sent anywhere except as the
answer to a request that already passed the gateway.

Capturing needs a small external tool, tried in order:

  ffmpeg    reads the camera as a continuous MJPEG stream (~15 fps), so the
            picture is smooth and the camera stays warm and bright.
  imagesnap a fallback that keeps the camera open in time-lapse mode (~2 fps).

Each tool delivers whole JPEG frames into one in-memory slot. If a tool cannot
produce a frame (no camera, no permission), the next is tried; if none can, the
state is "test" and a clearly labelled test picture is shown. Only a whole, real
JPEG is ever treated as a picture, so a half-written or failed capture becomes
the test picture, never a blank.
"""

import logging
import shutil
import subprocess
import threading
import time
from collections.abc import Callable

log = logging.getLogger("sentinel")

OFF, LIVE, TEST = "off", "live", "test"
TIMELAPSE = 0.5  # seconds between imagesnap frames; about twice a second
WARMUP = 1.2  # let auto-exposure settle before imagesnap's first frame, or it is dark
STARTUP_GRACE = 8.0  # a first frame, with its permission prompt, may be slow
POLL = 0.15
MIN_FRAME_BYTES = 1500
MAX_FRAME_BYTES = 4_000_000
SOI, EOI = b"\xff\xd8", b"\xff\xd9"

# Deliver returns True when the frame was accepted, so a capturer can tell whether
# it is actually producing pictures and give up in favour of the next tool.
Deliver = Callable[[bytes], bool]


def valid_jpeg(data: bytes) -> bool:
    """A whole JPEG, not a black square (handled by a warm camera) but a real file."""
    return MIN_FRAME_BYTES <= len(data) <= MAX_FRAME_BYTES and data[:2] == SOI and data[-2:] == EOI


class FfmpegMjpegCapturer:
    """ffmpeg reads the camera as a continuous MJPEG stream and we split the frames."""

    def __init__(self, tool: str) -> None:
        self._tool = tool

    def _command(self) -> list[str]:
        # avfoundation needs a framerate the device lists (30), then we cap output to 15.
        return [
            self._tool, "-hide_banner", "-loglevel", "error", "-nostdin",
            "-f", "avfoundation", "-framerate", "30", "-video_size", "640x480", "-i", "0",
            "-r", "15", "-c:v", "mjpeg", "-q:v", "7", "-f", "mjpeg", "pipe:1",
        ]

    def capture(self, stop: threading.Event, deliver: Deliver) -> None:
        proc = subprocess.Popen(
            self._command(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0
        )
        buffer = bytearray()
        started = time.monotonic()
        got = False
        try:
            while not stop.is_set():
                if proc.poll() is not None:
                    return  # ffmpeg stopped: no camera, or no permission
                chunk = proc.stdout.read(65536) if proc.stdout else b""
                if not chunk:
                    return
                buffer += chunk
                for frame in _split_frames(buffer):
                    got = deliver(frame) or got
                if not got and time.monotonic() - started > STARTUP_GRACE:
                    return  # producing nothing: let the next tool try
        finally:
            _end(proc)


class ImagesnapCapturer:
    """A fallback. imagesnap -t keeps the camera open, so frames stay bright."""

    def __init__(self, tool: str) -> None:
        self._tool = tool

    def capture(self, stop: threading.Event, deliver: Deliver) -> None:
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory(prefix="sentinel-cam-") as folder:
            out = Path(folder) / "f.jpg"
            command = [self._tool, "-q", "-w", str(WARMUP), "-t", str(TIMELAPSE), str(out)]
            proc = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            started = time.monotonic()
            got = False
            try:
                while not stop.wait(POLL):
                    if proc.poll() is not None:
                        return
                    files = sorted(Path(folder).glob("f-*.jpg"), key=lambda p: p.stat().st_mtime)
                    if files:
                        try:
                            data = files[-1].read_bytes()
                        except OSError:
                            data = b""
                        if data:
                            got = deliver(data) or got  # a half-written frame is skipped
                        for old in files[:-1]:
                            old.unlink(missing_ok=True)
                    if not got and time.monotonic() - started > STARTUP_GRACE:
                        return
            finally:
                _end(proc)


def _split_frames(buffer: bytearray) -> list[bytes]:
    """Pull every whole SOI..EOI frame out of the running buffer, leaving the rest."""
    frames: list[bytes] = []
    while True:
        start = buffer.find(SOI)
        if start < 0:
            if len(buffer) > 2 * MAX_FRAME_BYTES:
                del buffer[:-1]  # junk, not a JPEG: do not grow without bound
            break
        if start:
            del buffer[:start]
        end = buffer.find(EOI, 2)
        if end < 0:
            if len(buffer) > 2 * MAX_FRAME_BYTES:
                del buffer[:]  # one "frame" far too big to be real
            break
        frames.append(bytes(buffer[: end + 2]))
        del buffer[: end + 2]
    return frames


def _end(proc: "subprocess.Popen") -> None:
    proc.terminate()
    try:
        proc.wait(2)
    except subprocess.TimeoutExpired:
        proc.kill()


def find_capturers() -> list[object]:
    """Every capture tool present, best first. ffmpeg streams; imagesnap is the fallback."""
    found: list[object] = []
    if tool := shutil.which("ffmpeg"):
        found.append(FfmpegMjpegCapturer(tool))
    if tool := shutil.which("imagesnap"):
        found.append(ImagesnapCapturer(tool))
    return found


class Webcam:
    def __init__(self, capturers: list[object] | None | bool = None) -> None:
        # None auto-detects real tools; False forces none; a list is used as given (tests).
        if capturers is None:
            self._capturers: list[object] = find_capturers()
        elif capturers is False:
            self._capturers = []
        else:
            self._capturers = list(capturers)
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
        if on and self._capturers:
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

    def _deliver(self, data: bytes) -> bool:
        # Validated here too, so no capturer can ever push a blank or half-written frame.
        if valid_jpeg(data):
            self._frame, self._working = data, True
            return True
        return False

    def _run(self) -> None:
        for capturer in self._capturers:
            if self._stop.is_set():
                return
            try:
                capturer.capture(self._stop, self._deliver)
            except Exception:
                log.exception("the webcam capture failed; trying the next tool")
            if self._working:
                return  # it produced pictures; a later turn-off ended it
            # It delivered nothing: fall through to the next tool, else a test picture.
