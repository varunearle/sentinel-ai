import type { DeviceCheck, GatewayEvent, HomeDevice } from "./api";

export const GATEWAY_IP = "10.20.0.1";
const ADDRESS = /\b\d{1,3}(?:\.\d{1,3}){3}\b/g;

export const clockTime = (iso: string) =>
  new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });

// The page explains what the server calls "Decoy camera" and "Smart camera".
const PLAIN_LABEL: Record<string, string> = {
  camera: "Real camera",
  decoy_camera: "Fake camera (decoy)",
};

export const labelOf = (device: HomeDevice) => PLAIN_LABEL[device.key] ?? device.label;

/** A real computer on the network, not one of the simulated devices. */
export const isReal = (event: GatewayEvent) => event.source_type === "live_lan";

/** Who an address belongs to, in words. Unknown addresses keep their number. */
export function nameOf(ip: string, home: HomeDevice[]): string {
  if (ip === GATEWAY_IP) return "SENTINEL gateway";
  const device = home.find((d) => d.ip === ip);
  if (device) return labelOf(device);
  return ip.startsWith("10.20.0.") ? "Unknown address" : "Internet server";
}

/** Name first, then the address. */
export const addressName = (ip: string, home: HomeDevice[]) => `${nameOf(ip, home).replace(" (decoy)", "")} (${ip})`;

/** Puts names into a sentence the server wrote with addresses. The page calls the decoy "fake camera". */
export const withNames = (text: string, home: HomeDevice[]) =>
  text
    .replace(/\bdecoy(?: camera)?\b/g, "fake camera")
    .replace(ADDRESS, (ip) => (home.some((d) => d.ip === ip) ? addressName(ip, home) : ip));

/** The device that really answered, or null. It is not always the one that was asked. */
export const answeredBy = (event: GatewayEvent): string | null =>
  event.outcome === "answered" ? (event.diverted_to ?? event.dst_ip) : null;

export function sentBy(event: GatewayEvent): string {
  if (event.origin === "scanner") return "SENTINEL scan";
  if (event.origin === "verifier") return "SENTINEL test request, sent with this address to check a response";
  if (isReal(event)) return "A real computer on the network";
  return "A device in the home";
}

export function whatHappened(event: GatewayEvent): string {
  // The port inside the home is not the one the computer really used, and nothing was encrypted.
  if (isReal(event)) return `${event.method} ${event.path}`;
  const security = event.tls ? "encrypted" : "plain";
  if (event.protocol === "ping") return "Ping";
  if (event.protocol === "connect") return `Connect to port ${event.port}, ${security}`;
  const login = event.token_sha256 ? " with a key" : event.username ? ` as ${event.username}` : "";
  return `${event.method} ${event.path}${login} on port ${event.port}, ${security}`;
}

export function gatewayDecision(event: GatewayEvent): string {
  if (event.decision === "block") return "Blocked";
  if (event.decision === "divert") return "Sent to the fake camera";
  return "Allowed";
}

/** The result of the automatic device check, in words. A check that broke never reads as clean. */
export function deviceCheckText({ status, problems }: DeviceCheck): string {
  const count = `${problems} ${problems === 1 ? "problem" : "problems"} found`;
  if (status === "done" && problems !== null) return `${count} on your devices.`;
  if (status === "partial" && problems !== null) return `${count}, but not every device could be checked.`;
  if (status === "failed") return "The device check failed, so problems are unknown.";
  return "Your devices are not checked yet.";
}

/** The same in a few words, for the first screen. */
export function deviceCheckShort({ status, problems }: DeviceCheck): string {
  const count = `${problems} device ${problems === 1 ? "problem" : "problems"} found`;
  if (status === "done" && problems !== null) return count;
  if (status === "partial" && problems !== null) return `${count}, check incomplete`;
  return status === "failed" ? "Device check failed" : "Devices not checked yet";
}

/** Whether the request got to the device it asked for. */
export function reached(event: GatewayEvent): string {
  if (event.decision !== "allow") return "No";
  if (event.outcome === "timeout") return "No device there";
  if (event.outcome === "closed") return "Port closed";
  return "Yes";
}

export function howItEnded(event: GatewayEvent): string {
  if (event.outcome === "blocked") return "Stopped at the gateway";
  if (event.outcome === "timeout") return "No answer";
  if (event.outcome === "closed") return "Port closed";
  if (event.outcome === "tls_failed") return "Encryption mismatch";
  if (event.auth === "accepted") return `${event.status} login accepted`;
  if (event.auth === "rejected" && event.token_sha256) return `${event.status} key rejected`;
  if (event.auth === "rejected") return `${event.status} login rejected`;
  return event.status === null ? "Answered" : String(event.status);
}

/** Signals made of many probes, so their timeline entries name no single target. */
export const isProbe = (rule: string) => ["scanning", "slow_scan", "shared_scan"].includes(rule);
