"""The pictures the camera port shows in live mode.

The same page is served whoever asks, so it never reveals whether the real
camera or the decoy answered. Only the picture inside differs: the real camera
shows the Mac's webcam (or a labelled test picture), the decoy shows a still,
empty room. Neither the page nor the decoy picture gives the decoy away.
"""

from datetime import datetime
from pathlib import Path

JPEG = "image/jpeg"
SVG = "image/svg+xml"

# The video stream is MJPEG: every part must be a JPEG (a browser will not render
# an SVG part), so the still decoy room, test picture and "off" card are kept here
# as JPEGs too, rendered once from the SVGs above. They are read on first use and
# held in memory; nothing is captured or written to disk.
_ASSETS = Path(__file__).parent / "assets"
_jpeg_cache: dict[str, bytes] = {}


def _asset(name: str) -> bytes:
    if name not in _jpeg_cache:
        _jpeg_cache[name] = (_ASSETS / f"{name}.jpg").read_bytes()
    return _jpeg_cache[name]


def stream_frame(role: str, webcam) -> bytes:
    """One JPEG for the video stream: the empty room when diverted, else the camera."""
    if role == "decoy":
        return _asset("decoy_room")
    if webcam.state == "off":
        return _asset("camera_off")
    frame = webcam.frame()
    return frame if frame is not None else _asset("test_picture")

_FRAME = (
    '<svg xmlns="http://www.w3.org/2000/svg" width="640" height="480" viewBox="0 0 640 480" '
    'font-family="monospace">{body}'
    '<circle cx="28" cy="28" r="7" fill="#e5484d"/><text x="44" y="33" fill="#fff" font-size="18">REC</text>'
    '<text x="624" y="33" fill="#fff" font-size="18" text-anchor="end">{time}</text>'
    '<text x="624" y="462" fill="#cdd7de" font-size="16" text-anchor="end">CAM-01</text></svg>'
)


def _svg(body: str) -> tuple[str, bytes]:
    now = datetime.now().strftime("%H:%M:%S")
    return SVG, _FRAME.format(body=body, time=now).encode()


def decoy_room() -> tuple[str, bytes]:
    """A still, ordinary room. Looks like any camera view; says nothing about being fake."""
    body = (
        '<rect width="640" height="480" fill="#2a2f3a"/>'
        '<rect y="330" width="640" height="150" fill="#3a2f28"/>'  # floor
        '<rect x="70" y="90" width="150" height="150" fill="#1d2230" stroke="#55606f"/>'  # window
        '<line x1="145" y1="90" x2="145" y2="240" stroke="#55606f"/>'
        '<line x1="70" y1="165" x2="220" y2="165" stroke="#55606f"/>'
        '<rect x="360" y="250" width="180" height="90" rx="8" fill="#4a4036"/>'  # sofa
        '<rect x="360" y="215" width="180" height="45" rx="8" fill="#5a4e40"/>'
        '<text x="320" y="250" fill="#8a94a0" font-size="20" text-anchor="middle">No motion</text>'
    )
    return _svg(body)


def test_picture() -> tuple[str, bytes]:
    """Honest: this is not a camera. Shown when no webcam can be read."""
    body = (
        '<rect width="640" height="480" fill="#12232e"/>'
        '<rect x="20" y="20" width="600" height="440" fill="none" stroke="#2c7a62" stroke-width="2"/>'
        '<text x="320" y="210" fill="#fff" font-size="30" text-anchor="middle">Test picture</text>'
        '<text x="320" y="250" fill="#9fb0bb" font-size="18" text-anchor="middle">No camera on this Mac.</text>'
        '<text x="320" y="276" fill="#9fb0bb" font-size="18" text-anchor="middle">This is not a real camera view.</text>'
    )
    return _svg(body)


def camera_off() -> tuple[str, bytes]:
    body = (
        '<rect width="640" height="480" fill="#0c1419"/>'
        '<text x="320" y="240" fill="#9fb0bb" font-size="24" text-anchor="middle">The camera is off.</text>'
        '<text x="320" y="276" fill="#6b7a85" font-size="16" text-anchor="middle">'
        'The owner turns it on from the dashboard.</text>'
    )
    return _svg(body)


def real_room(webcam) -> tuple[str, bytes]:
    """What the real camera shows: the webcam frame, or an honest stand-in."""
    state = webcam.state
    if state == "off":
        return camera_off()
    frame = webcam.frame()
    if frame is not None:
        return JPEG, frame
    return test_picture()


# A plain viewer: a login (factory default, prefilled to show the weakness), then
# the picture. It shows the smooth MJPEG video stream, and falls back by itself to
# a still fetched about twice a second if the stream cannot run. It reveals nothing
# about the camera: the empty room arrives as video exactly as the real view would.
CAMERA_PAGE = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Camera</title>
<link rel="icon" href="data:,">
<style>
body{font:17px/1.5 system-ui,sans-serif;margin:0;background:#0c1419;color:#e8edf0;text-align:center}
h1{font-size:20px;margin:14px}form{margin:14px}input,button{font:inherit;padding:8px 10px;margin:3px;border-radius:5px;border:1px solid #55606f}
input{background:#1d2230;color:#fff}button{background:#2c7a62;color:#fff;border-color:#2c7a62;cursor:pointer}
img{max-width:96vw;width:640px;background:#000;border:1px solid #2a2f3a}
#msg{color:#ffd591;min-height:24px}
</style></head><body>
<h1>Camera</h1>
<form id="f"><input id="u" value="admin" aria-label="User"><input id="p" type="password" value="admin" aria-label="Password">
<button>Show camera</button></form>
<p id="msg">Log in to see the camera.</p>
<img id="v" alt="Camera view" width="640" height="480" hidden>
<script>
var timer=null,fell=false;
function cred(){return document.getElementById('u').value+':'+document.getElementById('p').value;}
function auth(){return 'Basic '+btoa(cred());}
function msg(t){document.getElementById('msg').textContent=t;}
function stopPoll(){if(timer){clearInterval(timer);timer=null;}}
// The still fallback: fetch one picture about twice a second.
function poll(){
 fetch('/snapshot',{headers:{Authorization:auth()},cache:'no-store'}).then(function(r){
  if(r.status===401){stopPoll();msg('Login failed. The camera refused that password.');return;}
  if(!r.ok)throw 0;
  return r.blob().then(function(b){
   var img=document.getElementById('v');img.hidden=false;
   var old=img.src;img.src=URL.createObjectURL(b);if(old.indexOf('blob:')===0)URL.revokeObjectURL(old);
   msg('Live. Renewed about twice a second.');
  });
 }).catch(function(){msg('No signal. The gateway may have blocked or diverted this.');});
}
function startStills(){if(fell)return;fell=true;stopStream();msg('Live. Renewed about twice a second.');poll();timer=setInterval(poll,500);}
function stopStream(){var img=document.getElementById('v');img.onload=null;img.onerror=null;if((img.getAttribute('src')||'').indexOf('/stream')===0)img.removeAttribute('src');}
// The smooth video: one long request the browser shows frame by frame.
function startStream(){
 var img=document.getElementById('v');img.hidden=false;var ok=false;
 img.onload=function(){ok=true;msg('Live video.');};
 img.onerror=function(){startStills();};   // stream could not run: fall back to stills
 img.src='/stream?k='+encodeURIComponent(btoa(cred()));
 setTimeout(function(){if(!ok)startStills();},3500);
}
document.getElementById('f').addEventListener('submit',function(e){
 e.preventDefault();stopPoll();fell=false;
 // Prove the login once, then start the video; a bad password never starts it.
 fetch('/snapshot',{headers:{Authorization:auth()},cache:'no-store'}).then(function(r){
  if(r.status===401){msg('Login failed. The camera refused that password.');return;}
  startStream();
 }).catch(function(){msg('No signal. The gateway may have blocked or diverted this.');});
});
</script></body></html>"""
