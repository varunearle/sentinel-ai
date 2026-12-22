# SENTINEL — Live mode

Live mode runs SENTINEL on a real network between two computers on the same phone
hotspot: the Mac runs SENTINEL, a second laptop plays the attacker. Every event on
the dashboard comes from a real network request. This is a trial for a demo, not a
router or a product.

## Setup (once)

1. Turn on a phone hotspot. Join it from **both** the Mac and the other laptop.
   Turn off any VPN on the Mac.
2. For a real webcam picture, install a capture tool on the Mac (optional — without
   one you get a labelled test picture, see *Camera*):

   ```
   brew install ffmpeg
   ```

## Start and stop

Start everything (from the `app-live` folder on the Mac):

```
./live/start.py
```

It prints, in big text, the address to open on the other laptop (for example
`http://10.20.161.195:8048`), and opens the dashboard on the Mac at
`http://localhost:3000`. Keep that window open.

`./live/start.py` runs live mode; `./live/start.py --guided` runs the in-browser
guided simulation instead (the guided tour and attack buttons, no second laptop).

Stop everything, from any terminal on the Mac:

```
./live/stop.py
```

`Ctrl+C` in the start window also stops everything. Both shut the server and the
dashboard down in order and delete the live records.

The attacker laptop runs the small script `live/attacker.py` (copy it over first):

```
python3 attacker.py 10.20.161.195      # the address start.py showed, without the port
```

Its menu: `1` search, `2` try the factory password, `3` open files, `4` use the
stolen key, `5` try the home again, `q` quit.

## What is real, what is software

**Real**

- Two separate computers and real network requests over the hotspot.
- The Mac's **webcam**: captured live (ffmpeg at ~15 fps, imagesnap as a fallback),
  shown as video on the camera address. Only the newest frame is held in memory;
  nothing is recorded and nothing leaves the Mac.
- The **diversion**: once a sender's risk score passes 50, SENTINEL sends its camera
  requests to a decoy, so the same address shows a still, empty room instead of the
  webcam — without the attacker opening any new address.
- The **block**: at score 80 SENTINEL stops that computer. A blocked sender can still
  open a connection, but gets no answer on any port.

**Software (not real)**

- The **smart lock** and **bulb** are software devices inside SENTINEL.
- **One port stands for one device address.** Home addresses `10.20.0.2`–`10.20.0.63`
  map to ports `8002`–`8063` on the Mac; the camera is at `10.20.0.48` → port `8048`.
- SENTINEL is **not a router**. It does not protect other devices on the Wi-Fi; it
  only answers on its own ports on the Mac.
- The dashboard and its API (`http://localhost:3000`, port `8000`) are bound to the
  Mac only (`127.0.0.1`) and are **not** reachable from the hotspot.
- **Background household traffic is off** in live mode. The house is quiet until a
  real request arrives, so everything you see on the dashboard is real traffic.

Never claim more than this.

## Camera

On the other laptop, open the camera address in a browser, log in with the factory
default `admin` / `admin` (that weak default is the point), and the webcam plays as
video. Run the attacker's steps `1` and `2` to pass score 50 and watch the same
address switch to the empty room; step `4` blocks the laptop and the picture stops.

- **First use:** macOS asks for camera permission. Grant it to the Terminal app, then
  press **Turn camera on** again on the dashboard.
- **No capture tool, or permission refused:** the camera shows a clearly labelled
  **test picture** ("This is not a real camera view"), never a blank and never a
  pretended camera. Install `ffmpeg` and grant permission to get the real webcam.
- Turning the camera off forgets the last frame.

## If something fails

**The camera shows the test picture instead of the webcam**

- Install a capture tool: `brew install ffmpeg`.
- Grant camera permission: System Settings → Privacy & Security → Camera → enable
  Terminal, then restart SENTINEL.
- It will try ffmpeg first, then imagesnap, then fall back to the test picture. The
  test picture is the honest, expected result when no camera can be read.

**The network changed / the other laptop cannot reach the Mac**

- Make sure both computers are on the **same** hotspot and any VPN is off.
- `This Mac is on no network` — join the hotspot, then run `./live/start.py` again.
- `The network changed (this Mac was X, now Y)` — the hotspot handed out a new
  address. Rejoin the hotspot and run the same command again.
- Wrong address detected — pass the right one: `./live/start.py --address 172.20.10.2`.
- The address works but nothing loads on the other laptop: confirm it is typed with
  the port (`http://ADDRESS:8048`), and that the hotspot is not set to block devices
  from talking to each other (some phones call this "client isolation" or "AP
  isolation" — turn it off).

**A port is already in use**

- `Port 8000/3000 ... is in use` means another copy of SENTINEL is already running.
  Stop it with `./live/stop.py`, then start again.

**Stopping leaves something behind**

- Run `./live/stop.py` again; it reports what, if anything, is still up. As a last
  resort, press `Ctrl+C` in the start window.
