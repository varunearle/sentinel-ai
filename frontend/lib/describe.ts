import type { Device, GatewayEvent } from "./api";

const GATEWAY_IP = "10.20.0.1";

export const clockTime = (iso: string) =>
  new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });

export function deviceName(device: Device): string {
  const name = device.model ?? device.hostname ?? "Unknown device";
  return device.decoy ? `${name} (decoy)` : name;
}

/** An address, with a name only if discovery has found one. */
export function addressName(ip: string, devices: Device[]): string {
  if (ip === GATEWAY_IP) return `${ip} SENTINEL gateway`;
  const device = devices.find((d) => d.ip === ip);
  return device ? `${ip} ${deviceName(device)}` : ip;
}

export function sentBy(event: GatewayEvent): string {
  if (event.origin === "scanner") return "SENTINEL scan";
  if (event.origin === "verifier") return "SENTINEL test request, sent with this address to check a response";
  return "A device in the home";
}

export function whatHappened(event: GatewayEvent): string {
  const security = event.tls ? "encrypted" : "plain";
  if (event.protocol === "ping") return "Ping";
  if (event.protocol === "connect") return `Connect to port ${event.port}, ${security}`;
  const login = event.token_sha256 ? " with a token" : event.username ? ` as ${event.username}` : "";
  return `${event.method} ${event.path}${login} on port ${event.port}, ${security}`;
}

export function howItEnded(event: GatewayEvent): string {
  if (event.decision === "divert") return `Diverted, ${ending(event).toLowerCase()} from the decoy`;
  return ending(event);
}

function ending(event: GatewayEvent): string {
  if (event.outcome === "blocked") return "Blocked at the gateway";
  if (event.outcome === "timeout") return "No answer";
  if (event.outcome === "closed") return "Port closed";
  if (event.outcome === "tls_failed") return "Encryption mismatch";
  if (event.auth === "accepted") return `${event.status} login accepted`;
  if (event.auth === "rejected" && event.token_sha256) return `${event.status} token rejected`;
  if (event.auth === "rejected") return `${event.status} login rejected`;
  return event.status === null ? "Answered" : String(event.status);
}
