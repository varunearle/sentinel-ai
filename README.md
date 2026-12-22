# SENTINEL AI

A simulated smart home that finds its weak devices and catches attackers with a decoy camera. Built for PS-CYBER-01.

**Everything here is a controlled simulation.** Devices, firmware versions and passwords are invented. Nothing
connects to a real device.

## What works now (Checkpoints 1 to 4)

- **Simulated home:** camera, lock, bulb, speaker, hub, owner's phone, and a guest phone that can join.
- **Gateway:** the only path between devices. It stamps the real source address and records every request in SQLite.
- **Discovery:** pings 61 addresses, tries 5 ports and identifies devices from their answers. The scanner code never
  imports the device definitions, and a test enforces that. Addresses are random in each lab.
- **Vulnerability checks:** factory password, missing login, plain-text service and old firmware. Each has evidence
  linked to stored events, a fix and an OWASP IoT Top 10 (2018) category.
- **Separate labs:** one per visitor, with reset, expiry, session limits and rate limits.
- **Decoy camera:** answers like the real camera and holds nothing real. The owner's page labels it. Its answers do not.
- **Honeytoken:** a made-up lock token, new each time the decoy's backup file is opened. It opens nothing. The server
  keeps its hash, who took it, when, and each use. The page shows only its last
  four characters.
- **Attacker:** four fixed steps through the gateway: scan, try default passwords, open files, use the token.
  The attacker code cannot import the home or the decoy, and a test enforces that.
- **Detection:** six rules, each linked to stored events. Everything one source does becomes one incident with a
  timeline. If a second device uses a stolen token, both belong to the same incident.
- **False alarm test:** a guest uses the bulb and mistypes a password twice, which scores 10 of 100.

- **Automatic defence:** fixed rules divert or block at the gateway, before a request reaches a device.
- **Approval:** the owner's devices are never diverted or blocked without the owner's Approve.
- **Check after every action:** SENTINEL sends a test request through the same gateway. The page says "confirmed" only
  if that request ended as expected.
- **Undo, expiry and audit log:** ending a block brings back what was in force before. Old evidence cannot trigger the
  same response again.
- **Investigator:** a report for each incident, written by Claude if a key is set and by fixed rules if not. The page
  says which.

- **Dashboard:** live map with the gateway in the middle, one sentence on what happened, risk score, and the owner's
  Undo, Approve and Reject on the first screen. Every line on the map is a stored event.
- **Guided demo:** runs the four real attack steps on the server with pauses. A step counts as done only when the
  server's answer shows its result. It can be stopped, continued and reset.
- **Results page:** calculated from the recorded runs of `backend/benchmark.py`. What was not measured says so.

## How the defence decides

| Score | Unknown source | Household device |
| --- | --- | --- |
| under 25 | monitor | monitor |
| 25 to 49 | alert | alert |
| 50 to 79 | divert: the decoy answers in place of the real camera | ask the owner |
| 80 and over | block for 15 minutes, never extended by more requests | ask the owner |

A source is the network address the gateway leased, tied to a hardware address. A household device is one whose hardware
address is on the owner's list. Names are never used, because a device can call itself anything.

The investigator can only read: events, device details, vulnerabilities and token history. It holds no function that
acts. Its report is thrown away if it cites an event that is not in this lab, names an unknown device or recommends
something outside the fixed list. The policy engine then judges the recommendation, and the page shows each refusal.

## AI settings

| Variable | Default | Meaning |
| --- | --- | --- |
| `ANTHROPIC_API_KEY` | none | without it, fixed rules write every report |
| `LLM_PROVIDER` | `anthropic` | `none` turns the AI off |
| `LLM_MODEL` | `claude-opus-5-6` | needs 30-day data retention at Anthropic |
| `LLM_RUNS_PER_DAY` | 100 | for the whole server |
| `LLM_RUNS_PER_DAY_PER_CLIENT` | 25 | for one network address; raise it if a whole venue shares one |

Each lab gets 6 AI runs an hour and each network address 30, with a daily limit too. The same evidence is not sent twice. These counters are in
memory, so a restart clears them. Set a spend limit in the Anthropic Console as well.

## Risk score

| Signal | Points | Counts when |
| --- | --- | --- |
| Honeytoken reuse | at least 80 in total | a honeytoken is presented anywhere |
| Decoy contact | 25 | a login or file request reaches the decoy |
| Network scanning | 15 | 10 addresses are probed within 60 seconds |
| Repeated login failures | 15 | 5 logins are rejected within 120 seconds |
| Unusual outbound traffic | 15 | a device contacts an internet server it does not normally use |
| Unexpected device traffic | 10 | two devices talk that normally do not |

Bands: 0 to 24 monitor, 25 to 49 alert, 50 to 74 high, 75 to 100 critical. Each event counts for one signal only.
The weights and thresholds are design choices, not validated values.

## Limits to be honest about

- The detection has been tested only against the scripted attack, guest visit and outbound request. There is no
  measured accuracy on real traffic.
- Time to block is measured inside this one process. It shows that the decision comes before the next request. It says
  nothing about the speed of a real router.
- A lab keeps its newest 5000 events plus those behind its incidents and latest actions. In a very busy lab, links in
  old audit entries can point to events that are gone. The entries themselves stay.
- A device that copies a household hardware address would be treated as that household device.
- "Normal" traffic is a fixed list for this home, not learned.
- A slow attacker who stays under the thresholds and never touches the decoy scores low.
- The network is in memory. "Encrypted" means the simulated service requires TLS; no real TLS handshake happens.
- All identity clues come from the device itself, so "high confidence" means they agree, not that they are proven.
- Labs live in memory in one process. A restart ends every lab, and the page then starts a new one.

## Run it

Needs Python 3.14 (tested on 3.14.6) and Node (tested on 26).

    cd backend
    python3.14 -m venv .venv
    .venv/bin/pip install -r requirements-dev.txt
    .venv/bin/python -m pytest -q
    .venv/bin/uvicorn --factory sentinel.main:create_app --port 8000 --no-proxy-headers

In a second terminal:

    cd frontend
    npm ci
    npm run build
    npm start

Open http://localhost:3000.

## Test the dashboard

The browser tests use the installed Google Chrome and start both servers themselves if nothing runs on ports 8000 and
3000. Build the page first.

    cd frontend
    npm run build
    npm test

`backend/tests/e2e_server.py` is the real app with higher rate limits. It is for these tests only.

## Measure

    cd backend
    .venv/bin/python benchmark.py https://sentinel-ai-api-mjys.onrender.com

It runs 30 attacks, 30 guest visits and 10 infected phones in 10 labs, and writes every run to
`frontend/public/evidence/<run id>/`. Commit that folder and `frontend/evidence/latest.json` to update the Results page.

## Deploy

Push this repo to GitHub first.

1. **Render, backend.** Dashboard, **New**, **Blueprint**, pick this repo. `render.yaml` fills in everything except
   `ALLOWED_ORIGINS`. Enter `https://placeholder.invalid` for now and apply. Check `https://<name>.onrender.com/api/health`.
2. **Vercel, frontend.** **Add New**, **Project**, import this repo. Set **Root Directory** to `frontend`. Add the
   environment variable `NEXT_PUBLIC_API_URL` with the Render address, no trailing slash. Deploy.
3. **Render again.** Open the service, **Environment**, set `ALLOWED_ORIGINS` to the exact Vercel production address
   (for example `https://name.vercel.app`), save and deploy.

The free Render plan sleeps after 15 minutes without traffic and takes about a minute to wake.
