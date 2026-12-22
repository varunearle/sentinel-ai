import type { GatewayEvent, LabState } from "./api";
import { GATEWAY_IP, isProbe } from "./describe";

// Turns stored gateway events into the lines on the map. A line exists only
// because events exist. Nothing here makes up traffic.

export type FlowKind = "normal" | "suspicious" | "diverted" | "blocked";
export type Flow = {
  id: string;
  from: string;
  to: string;
  kind: FlowKind;
  events: number[];
  usesFakeKey: boolean;
};

/** How long after its arrival an event still counts as happening now. */
export const LIVE_MS = 9000;
/** One attack step takes a few milliseconds on the server. */
const BURST_MS = 1000;
const ALERT_FROM = 25;

type Lab = Pick<LabState, "home" | "incidents">;

export function nodeOf(ip: string, home: LabState["home"]): string {
  if (ip === GATEWAY_IP) return "gateway";
  return home.find((d) => d.ip === ip)?.key ?? (ip.startsWith("10.20.0.") ? "nobody" : "internet");
}

/** The incident this event belongs to, if any. */
export function incidentOf(event: GatewayEvent, incidents: LabState["incidents"]): number | null {
  const found = incidents.find((incident) =>
    incident.timeline.some((entry) => {
      if (entry.src_ip !== event.src_ip) return false;
      if (entry.events.includes(event.seq)) return true;
      // The server lists only the first events of a scan. The rest of the burst belongs to it too.
      return isProbe(entry.rule) && Math.abs(Date.parse(event.ts) - Date.parse(entry.ts)) <= BURST_MS;
    }),
  );
  return found?.number ?? null;
}

/** No rule counts this request, but the same device raised an alert in the same step. */
const inAlertBurst = (event: GatewayEvent, incidents: LabState["incidents"]) =>
  incidents.some(
    (incident) =>
      incident.score >= ALERT_FROM &&
      incident.timeline.some(
        (t) => t.src_ip === event.src_ip && Math.abs(Date.parse(event.ts) - Date.parse(t.ts)) <= BURST_MS,
      ),
  );

export function kindOf(event: GatewayEvent, incidents: LabState["incidents"]): FlowKind {
  if (event.decision === "block") return "blocked";
  if (event.decision === "divert") return "diverted";
  return incidentOf(event, incidents) !== null || inAlertBurst(event, incidents) ? "suspicious" : "normal";
}

export function flowsFrom(events: GatewayEvent[], lab: Lab): Flow[] {
  const flows = new Map<string, Flow>();
  for (const event of events) {
    // Test requests borrow an address, so they must not look like that device's traffic.
    if (event.origin === "verifier") continue;
    // A scan also calls addresses where nothing is. No line goes to a device that did not get it.
    if (event.outcome === "timeout") continue;
    const from = nodeOf(event.src_ip, lab.home);
    const to = nodeOf(event.diverted_to ?? event.dst_ip, lab.home);
    if (from === "nobody" || to === "nobody" || from === to) continue;
    const kind = kindOf(event, lab.incidents);
    const id = `${from}>${to}:${kind}`;
    const flow = flows.get(id) ?? { id, from, to, kind, events: [], usesFakeKey: false };
    flow.events.push(event.seq);
    flow.usesFakeKey ||= event.token_sha256 !== null;
    flows.set(id, flow);
  }
  // One request in a burst can look normal. The pair is then still suspicious.
  return [...flows.values()].filter((f) => f.kind !== "normal" || !flows.has(`${f.from}>${f.to}:suspicious`));
}

/** The most recent burst of traffic that was not normal. */
export function lastIncidentTraffic(events: GatewayEvent[], lab: Lab): GatewayEvent[] {
  const unusual = events.filter((e) => e.origin === "home" && kindOf(e, lab.incidents) !== "normal");
  const last = unusual.at(-1);
  if (!last) return [];
  const end = Date.parse(last.ts);
  return unusual.filter((e) => e.src_ip === last.src_ip && end - Date.parse(e.ts) <= BURST_MS);
}
