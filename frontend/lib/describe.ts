import type { GatewayEvent, HomeDevice } from "./api";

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
  return "A device in the home";
}

export function whatHappened(event: GatewayEvent): string {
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
