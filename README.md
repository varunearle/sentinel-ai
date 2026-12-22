# SENTINEL AI

SENTINEL AI protects a smart home with deception. It finds weak devices, watches the traffic between them, sends
attackers to a fake camera, and blocks them when they use a fake key they stole there.

Built for the hackathon problem **PS-CYBER-01: Agentic AI for Securing Home IoT Devices Using Deception and Autonomous
Defence**.

- Live dashboard: https://sentinel-ai-eight-psi.vercel.app
- Measured results: https://sentinel-ai-eight-psi.vercel.app/results
- Backend: https://sentinel-ai-api-mjys.onrender.com/api/health

> **This is a controlled simulation.** The home, its devices, firmware versions, passwords and attacks are made up and
> run inside one server process. SENTINEL AI has not been connected to real cameras, locks or routers. The detection
> rules, the gateway decisions, the blocking and the audit log are real code that acts on that simulated traffic.

## The problem

Home cameras, locks and speakers are often sold with weak passwords and rarely get updates. The owner cannot see what
they do on the network, and nobody watches it for them. When one device is taken over, it can reach all the others.
The problem statement asks for a system that can discover devices, watch them, find weaknesses, detect attacks, respond
in real time, use deception, and show it all in one place.

## What it does

| Needed | How SENTINEL AI does it |
| --- | --- |
| Discover devices | Pings 61 addresses, tries 5 ports, and identifies devices from their answers |
| Find weaknesses | Factory password, missing login, unencrypted service, old firmware. Runs by itself in each new home |
| Watch behaviour | Every request passes one gateway, which records it |
| Detect attacks | Six rules, each linked to stored events, joined into one incident per attacker |
| Use deception | A decoy camera, and fake lock keys (honeytokens) that are new every time |
| Respond | Alerts, diverts or blocks by fixed rules, then sends a test request to check that it worked |
| Keep the owner in charge | The owner's devices are never blocked without approval. Every action can be undone |
| Explain | A written investigation for each incident, by an AI or by fixed rules. The page says which |

Each visitor gets a separate lab with random addresses.

## The attack, step by step

1. **Scan.** An unknown device looks for devices in the home. The score rises.
2. **Password.** It tries factory passwords on the cameras. One of them is the decoy. From a score of 50, requests to
   the real camera are **diverted**: the decoy answers and the real camera never sees them.
3. **Files.** The attacker opens a backup file on the decoy and takes a fake lock key.
4. **Key.** The attacker uses the fake key on the smart lock. Nobody else could have it, so this is certain proof. The
   gateway blocks the device for 15 minutes.
5. **Check.** SENTINEL sends its own test request through the same gateway. Only then does the page say "confirmed".
6. **Try again.** In the guided demo the attacker tries once more, and the gateway stops it.

## Architecture

```mermaid
flowchart LR
  visitor([Visitor's browser])
  subgraph vercel[Vercel]
    web[Dashboard<br/>Next.js]
  end
  subgraph render[Render: one Python process]
    api[Backend API<br/>FastAPI, lab keys, rate limits]
    subgraph lab[One separate lab per visitor, simulated]
      attacker[Scripted attacker]
      devices[Simulated devices<br/>camera, lock, bulb, speaker, hub, phones]
      gateway{{Gateway<br/>allow, divert or block}}
      decoy[Deception engine<br/>decoy camera]
      tokens[Honeytoken records<br/>who took it, who used it]
    end
    scanner[Discovery and<br/>weakness checks]
    detect[Detection and correlation<br/>six rules, one incident per source]
    policy[Policy engine<br/>fixed rules, approval, undo, check]
    investigator[Investigation desk<br/>checks every report]
    rules[Rule-based investigator<br/>fallback]
    store[(Audit log and events<br/>SQLite)]
  end
  ai[[AI provider, optional<br/>Anthropic or Google Gemini]]

  visitor --> web -->|HTTPS| api --> lab
  attacker --> gateway
  devices <--> gateway
  scanner --> gateway
  gateway -->|diverted| decoy
  decoy --> tokens
  gateway --> detect
  tokens --> detect
  detect --> policy
  policy -->|enforce and test| gateway
  gateway --> store
  detect --> store
  policy --> store
  store -->|read only| investigator
  investigator <-->|recorded facts, report| ai
  investigator --> rules
  investigator -.->|recommendation, compared only| policy
```

The AI has no path to the gateway. It can only read recorded facts and write a report. The policy engine decides by
fixed rules, whatever the report says.

**Stack:** Python 3.14, FastAPI, SQLAlchemy and SQLite on Render. Next.js 16, React 19 and TypeScript on Vercel. Tests
use pytest and Playwright.

## Virtual hardware

Five simulated boards sit **behind** the gateway: a smart lock, a smart bulb, the real camera, the fake camera and a
gateway panel. Each runs compiled Arduino firmware (`firmware/`) on a simulated ATmega328P chip in the browser, with
[avr8js](https://github.com/wokwi/avr8js). The parts are drawn by [Wokwi Elements](https://github.com/wokwi/wokwi-elements).
This is virtual hardware. No real board was used. The same sketches compile for a real Arduino Uno.

1. There is one security engine: the gateway. The boards add no second one.
2. The board queue is filled only from recorded gateway events that were delivered. Blocked requests never enter it, and
   diverted requests go to the fake camera board only.
3. What a board says is not trusted. It is shown beside the gateway's record and is never sent to the server.
4. Without the boards, detection, scores and blocking work the same.
5. The page never gets a raw key. The lock board compares a short fingerprint that is different in every lab.
6. Every lab and every reset has its own queue and its own key.

The lock's line protocol, at 9600 baud: `PAIR <key>`, `COUNT <n>`, `UNLOCK <seq> <key>` and `STATUS <seq>`, answered by
`OK <seq> OPEN` or `NO <seq> LOCKED`. The number on its display counts requests to open the door that reached the lock.
Status reads are not counted. To compile the sketches again, run `firmware/build.sh`.

## 3D home

Computers with a graphics card open the 3D home first. Phones open the 2D map, and one press changes between them.
The house, its rooms and its camera views were designed and written by
**Anudeep GRS** (branch `3d`), and look the same here. All of it is drawn in code with
[Three.js](https://threejs.org/) 0.187.0 (MIT licence). No outside models or photos are used.

- It only reads the visitor's own lab. It never decides, scores or blocks.
- A path is drawn only for a recorded gateway event. A blocked one ends at the gateway, a diverted one at the decoy.
- The front door opens only for the owner's accepted login.
- Both camera views are simulated.
- The page works before the house has loaded. On a phone nothing of it is downloaded before the press. Without WebGL
  the 2D map stays.

## How the defence decides

| Score | Unknown device | Household device |
| --- | --- | --- |
| under 25 | watch | watch |
| 25 to 49 | alert | alert |
| 50 to 79 | divert to the decoy | ask the owner |
| 80 and over | block for 15 minutes | ask the owner |

| Signal | Points | Counts when |
| --- | --- | --- |
| Fake key used | at least 80 in total | a honeytoken is presented anywhere |
| Decoy contact | 25 | a login or file request reaches the decoy |
| Slow network scanning | 25 | 20 addresses are tried within an hour, in 5 separate minutes |
| Shared network scanning | 25 | unknown devices that share the work together try 20 addresses within 10 minutes |
| Slow password guessing | 25 | 8 logins are refused within an hour, in 4 separate minutes, on devices it does not normally use |
| Shared password guessing | 25 | one device refuses 8 logins from unknown devices that share the work within 10 minutes |
| Repeated contact with an unknown server | 25 | the same server is contacted in 5 separate minutes within an hour |
| Stored files opened | 15 | files on a real device are opened by a source that has not touched the decoy |
| Network scanning | 15 | 10 addresses are tried within 60 seconds |
| Repeated login failures | 15 | 5 logins are refused within 120 seconds, or logins on 3 devices it does not normally use within an hour |
| Unusual outbound traffic | 15 | a device contacts an internet server it does not normally use |
| Unexpected device traffic | 10 | two devices talk that normally do not |

Slow and shared signals replace the points of the fast one, so each event counts for one signal only. No new signal can
block anyone on its own. The points and limits are design choices, not validated values. A household
device is one whose hardware address is on the owner's list. Names are never used, because a device can call itself
anything.

## Run it on your computer

Needs Python 3.14 and Node 20.9 or newer (tested on Python 3.14.6 and Node 26).

**Backend**

```bash
cd backend
python3.14 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/uvicorn --factory sentinel.main:create_app --port 8000 --no-proxy-headers
```

**Frontend**, in a second terminal

```bash
cd frontend
npm ci
npm run build
npm start
```

Open http://localhost:3000. No key and no settings are needed.

## Settings

Set these in the environment. Never put a key in a file in this repo.

| Variable | Where | Default | Meaning |
| --- | --- | --- | --- |
| `NEXT_PUBLIC_API_URL` | frontend, when building | `http://localhost:8000` | address of the backend, no slash at the end |
| `ALLOWED_ORIGINS` | backend | `http://localhost:3000` | exact address of the frontend. `*` is refused |
| `CLIENT_IP_HEADER` | backend | empty | the header the host's proxy sets with the visitor's address |
| `SENTINEL_DB` | backend | `sentinel.db` | database file. It is emptied at every start |
| `LLM_PROVIDER` | backend | see below | `anthropic`, `gemini` or `none` |
| `ANTHROPIC_API_KEY` | backend | none | key for Anthropic |
| `GEMINI_API_KEY` | backend | none | key for Google Gemini |
| `LLM_MODEL` | backend | see below | another model of the same provider |
| `LLM_RUNS_PER_DAY` | backend | 100 | AI reports a day for the whole server |
| `LLM_RUNS_PER_DAY_PER_CLIENT` | backend | 25 | AI reports a day for one network address |

### AI investigator

Pick one. Without `LLM_PROVIDER`, the server uses the provider that has a key (Anthropic first).

- **Anthropic:** `LLM_PROVIDER=anthropic` and `ANTHROPIC_API_KEY`. Default model `claude-opus-5-6`, which needs 30-day
  data retention at Anthropic.
- **Google Gemini:** `LLM_PROVIDER=gemini` and `GEMINI_API_KEY`. Default model `gemini-helium`. On Google's free tier,
  what is sent may be used to improve Google's products. SENTINEL AI sends only simulated data.

Restart the backend after a change. The dashboard names the model in use, and so does `agent.ai` in `/api/state`. Also
set a spend limit at the provider, because the daily counters here restart with the server.

**Fallback.** Fixed rules write the report when there is no key, when a limit is reached, when the provider fails or
takes over 45 seconds, and when an AI report fails a check. The page then says that fixed rules wrote it, and why.
Detection, diversion and blocking never wait for the AI.

More on models, sources and report checks: [docs/AI_PROVIDERS.md](docs/AI_PROVIDERS.md).

## Tests

```bash
cd backend
.venv/bin/python -m pytest -q
```

The browser tests use the installed Google Chrome. They start both servers if nothing runs on ports 3000 and 8000.

```bash
cd frontend
npm run build
npm test
```

To run them against a deployed copy, set `SITE` and `SITE_API` to its addresses.

What was run for this release, with outputs: [docs/VALIDATION.md](docs/VALIDATION.md).

## Benchmark and load test

```bash
cd backend
.venv/bin/python benchmark.py http://localhost:8000
.venv/bin/python load_test.py http://localhost:8000 --visitors 40
```

`benchmark.py` runs 30 attacks, 30 guest visits and 10 infected phones in 10 labs, and writes every run to
`frontend/public/evidence/<run id>/`. The Results page is calculated from that file. Times are **server processing
time**: from the gateway receiving the fake key to an active block, measured with `time.perf_counter_ns` in one
process. They hold no network time.

## Deploy

1. **Render, backend.** New, Blueprint, pick this repo. `render.yaml` fills in the rest. Enter
   `https://placeholder.invalid` for `ALLOWED_ORIGINS` for now. Leave the AI values empty if you have no key.
2. **Vercel, frontend.** Import this repo, set Root Directory to `frontend`, and add `NEXT_PUBLIC_API_URL` with the
   Render address.
3. **Render again.** Set `ALLOWED_ORIGINS` to the exact Vercel address and save.

Run one backend process only, because labs live in memory. The free Render plan sleeps after 15 minutes without
visitors. The page says so while it wakes.

## API

All answers are JSON. Send `Authorization: Bearer <token>` with every call except the first two.

| Call | What it does |
| --- | --- |
| `GET /api/health` | says that the server runs, and which commit |
| `POST /api/session` | creates a lab, returns its token and state |
| `DELETE /api/session` | deletes the lab |
| `POST /api/session/reset` | a new home in the same lab |
| `GET /api/state?after=N` | everything the dashboard shows, with events after number N |
| `GET /api/events/{n}` | one recorded event |
| `POST /api/scan` | checks the devices again |
| `POST /api/attack/{scan,password,files,token}` | one attack step |
| `POST /api/scenario/{guest,phone,outbound,door}` | guest visit, infected owner's phone, unknown upload, owner opens the door |
| `POST /api/actions/{id}/{approve,reject,undo}` | the owner's decision |
| `POST /api/incidents/{n}/investigate` | asks for a new report |
| `POST /api/home/{device}/connection` | plugs a simulated device in or out |
| `GET /api/audit` | the full audit log |

Errors look like `{"error": {"code": "...", "message": "..."}}`.

## Security limits

- One lab key opens one lab. There are no user accounts. The browser keeps the key in local storage.
- Limits count per lab and per network address. Visitors on one Wi-Fi share an address, so the limits per address are
  generous: 60 labs, of 100 in total. A person with many addresses could still fill the server.
- AI reports are checked against the records: events, addresses, scores, who really answered, and each claimed block,
  diversion, approval or key use. Free text cannot be proven true this way. That is why the AI only advises.
- AI counters are in memory. A restart clears them.
- A device that copies a household hardware address would be treated as that household device.

## Known limits

- No real hardware. The boards are simulated, and on a slow phone they can run slower than real time.
- No accuracy in real homes. It has been tested on its own simulated cases, and its scan limits on part of IoT-23.
- "Normal" traffic is a fixed list for this home. It is not learned.
- A slow attacker who stays under the limits and never touches the decoy scores low.
- "Encrypted" means that the simulated service asks for TLS. No real TLS handshake happens.
- Labs live in memory. A restart ends every lab, and the page then opens a new one and says so.
- A lab keeps its newest 5000 events, plus those its incidents and latest actions refer to.
- The free server is slow when many people attack at once. See the load test in
  [docs/VALIDATION.md](docs/VALIDATION.md).

## More

- [Questions a judge may ask](docs/JUDGE_QA.md)
- [Validation for this release](docs/VALIDATION.md)
- [AI providers and report checks](docs/AI_PROVIDERS.md)
