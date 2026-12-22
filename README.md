# SENTINEL AI

A simulated smart home that is scanned for devices and security problems. Built for PS-CYBER-01.

**Everything here is a controlled simulation.** Devices, firmware versions and passwords are invented. Nothing
connects to a real device.

## What works now (Checkpoint 1)

- **Simulated home:** camera, lock, bulb, speaker, hub, owner's phone, and a guest phone that can join.
- **Gateway:** the only path between devices. It stamps the real source address and records every request in SQLite.
- **Discovery:** pings 61 addresses, tries 5 ports and identifies devices from their answers. The scanner code never
  imports the device definitions, and a test enforces that. Addresses are random in each lab.
- **Vulnerability checks:** factory password, missing login, plain-text service and old firmware. Each has evidence
  linked to stored events, a fix and an OWASP IoT Top 10 (2018) category.
- **Separate labs:** one per visitor, with reset, expiry, session limits and rate limits.

Not built yet: decoy, honeytoken, attack detection, risk score, blocking, AI investigation, attacker console.

## Limits to be honest about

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

## Deploy

Push this repo to GitHub first.

1. **Render, backend.** Dashboard, **New**, **Blueprint**, pick this repo. `render.yaml` fills in everything except
   `ALLOWED_ORIGINS`. Enter `https://placeholder.invalid` for now and apply. Check `https://<name>.onrender.com/api/health`.
2. **Vercel, frontend.** **Add New**, **Project**, import this repo. Set **Root Directory** to `frontend`. Add the
   environment variable `NEXT_PUBLIC_API_URL` with the Render address, no trailing slash. Deploy.
3. **Render again.** Open the service, **Environment**, set `ALLOWED_ORIGINS` to the exact Vercel production address
   (for example `https://name.vercel.app`), save and deploy.

The free Render plan sleeps after 15 minutes without traffic and takes about a minute to wake.
