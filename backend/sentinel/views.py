"""The pictures the camera port shows in live mode.

The same page is served whoever asks, so it never reveals whether the real
camera or the decoy answered. Only the picture inside differs: the real camera
shows the Mac's webcam (or a labelled test picture), the decoy shows a still,
empty room. Neither the page nor the decoy picture gives the decoy away.
"""

from datetime import datetime

JPEG = "image/jpeg"
SVG = "image/svg+xml"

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
# the picture, fetched about twice a second. It reveals nothing about the camera.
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
var timer=null;
function auth(){return 'Basic '+btoa(document.getElementById('u').value+':'+document.getElementById('p').value);}
function poll(){
 fetch('/snapshot',{headers:{Authorization:auth()},cache:'no-store'}).then(function(r){
  if(r.status===401){stop();document.getElementById('msg').textContent='Login failed. The camera refused that password.';return;}
  if(!r.ok)throw 0;
  return r.blob().then(function(b){
   var img=document.getElementById('v');img.hidden=false;
   var old=img.src;img.src=URL.createObjectURL(b);if(old.indexOf('blob:')===0)URL.revokeObjectURL(old);
   document.getElementById('msg').textContent='Live. Renewed about twice a second.';
  });
 }).catch(function(){document.getElementById('msg').textContent='No signal. The gateway may have blocked or diverted this.';});
}
function stop(){if(timer){clearInterval(timer);timer=null;}}
document.getElementById('f').addEventListener('submit',function(e){e.preventDefault();stop();poll();timer=setInterval(poll,500);});
</script></body></html>"""
