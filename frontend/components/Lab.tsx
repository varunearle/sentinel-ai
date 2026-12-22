"use client";

import { useEffect, useState } from "react";
import { useLab } from "@/lib/useLab";
import { AttackerConsole } from "./AttackerConsole";
import { AuditLog } from "./AuditLog";
import { DeviceEntry } from "./DeviceEntry";
import { EventDialog } from "./EventDialog";
import { GatewayLog } from "./GatewayLog";
import { Incidents } from "./Incidents";

const SLOW_START_MS = 5000;

export function Lab() {
  const { lab, status, notice, busy, readEvent, readAudit, scan, reset, connect, attack, scenario, decide, investigate } =
    useLab();
  const [openEvent, setOpenEvent] = useState<number | null>(null);
  const [slow, setSlow] = useState(false);

  useEffect(() => {
    const timer = setTimeout(() => setSlow(true), SLOW_START_MS);
    return () => clearTimeout(timer);
  }, []);

  if (!lab) {
    return (
      <div className="waiting" role="status">
        <p>Setting up your lab.</p>
        {slow && <p>The server sleeps when unused. Waking it can take about a minute.</p>}
        {notice && <p className="muted">{notice}</p>}
      </div>
    );
  }

  const scanned = lab.last_scan;
  const problems = lab.devices.filter((d) => !d.decoy).flatMap((d) => d.checks).filter((c) => c.result === "found").length;

  return (
    <>
      <div className="bar">
        <p className="muted">
          {status === "ready" ? "Connected. " : "Connection lost. "}
          This lab is yours alone and ends at{" "}
          {new Date(lab.expires_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })} if left idle.
        </p>
        <button type="button" onClick={reset} disabled={busy !== null}>
          {busy === "reset" ? "Resetting" : "Reset lab"}
        </button>
      </div>
      {notice && (
        <p className="notice" role="status">
          {notice}
        </p>
      )}

      <section aria-labelledby="home-title">
        <h2 id="home-title">The simulated home</h2>
        <p className="muted">
          What is really plugged in. The scanner cannot see this list, so unplug something and scan again to test it.
        </p>
        <ul className="plugs">
          {lab.home.map((device) => (
            <li key={device.key}>
              <span>
                {device.label}
                <span className="muted"> {device.connected ? "connected" : "not connected"}</span>
              </span>
              <button
                type="button"
                disabled={busy !== null}
                aria-label={`${device.connected ? "Disconnect" : "Connect"} ${device.label}`}
                onClick={() => connect(device.key, !device.connected)}
              >
                {device.connected ? "Disconnect" : "Connect"}
              </button>
            </li>
          ))}
        </ul>
      </section>

      <div className="sides">
        <AttackerConsole
          attacker={lab.attacker}
          busy={busy}
          onStep={attack}
          onScenario={scenario}
          onEvent={setOpenEvent}
        />
        <Incidents
          incidents={lab.incidents}
          investigations={lab.investigations}
          tokens={lab.honeytokens}
          actions={lab.actions}
          devices={lab.devices}
          busy={busy}
          aiAvailable={lab.agent.ai !== null}
          onDecide={decide}
          onInvestigate={investigate}
          onEvent={setOpenEvent}
        />
      </div>

      <section aria-labelledby="found-title">
        <div className="bar">
          <h2 id="found-title">What SENTINEL found</h2>
          <button type="button" className="primary" onClick={scan} disabled={busy !== null}>
            {busy === "scan" ? "Scanning" : "Scan the network"}
          </button>
        </div>
        {scanned ? (
          <p className="muted">
            Scan {scanned.number} tried {scanned.addresses_tried} addresses with {scanned.probes_sent} probes in{" "}
            {scanned.duration_ms} ms. {scanned.devices_answered} devices answered. {problems}{" "}
            {problems === 1 ? "problem" : "problems"} listed, not counting the decoy.
          </p>
        ) : (
          <p className="empty">Nothing found yet. Scan the network to look for devices.</p>
        )}
        {lab.devices.map((device) => (
          <DeviceEntry key={device.mac} device={device} onEvent={setOpenEvent} />
        ))}
      </section>

      <AuditLog entries={lab.audit} readAudit={readAudit} onEvent={setOpenEvent} />
      <GatewayLog events={lab.events} devices={lab.devices} onEvent={setOpenEvent} />
      <EventDialog seq={openEvent} devices={lab.devices} readEvent={readEvent} onClose={() => setOpenEvent(null)} />
    </>
  );
}
