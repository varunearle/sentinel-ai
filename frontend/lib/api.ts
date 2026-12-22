// Typed client for the lab API. The token goes in a header, never in a URL.

export const API_URL = (process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000").replace(/\/+$/, "");

export type HomeDevice = { key: string; label: string; connected: boolean };

export type Check = {
  id: string;
  title: string;
  severity: "high" | "medium";
  owasp: string;
  fix: string;
  result: "found" | "passed" | "not_applicable";
  evidence: string;
  events: number[];
};

export type Device = {
  mac: string;
  ip: string;
  hostname: string | null;
  type: string;
  confidence: "high" | "medium" | "low" | "none";
  model: string | null;
  firmware: string | null;
  services: { port: number; tls: boolean; events: number[] }[];
  clues: { kind: string; type: string; text: string; events: number[] }[];
  registered: boolean;
  decoy: boolean;
  answered_last_scan: boolean;
  first_seen: string;
  last_seen: string;
  checks: Check[];
};

export type GatewayEvent = {
  seq: number;
  ts: string;
  origin: "scanner" | "home";
  src_ip: string;
  dst_ip: string;
  protocol: "ping" | "connect" | "http";
  port: number | null;
  tls: boolean | null;
  method: string | null;
  path: string | null;
  username: string | null;
  auth: "none" | "accepted" | "rejected";
  outcome: "answered" | "timeout" | "closed" | "tls_failed";
  status: number | null;
  token_sha256: string | null;
  source_type: string;
};

export type Scan = {
  number: number;
  started_at: string;
  duration_ms: number;
  addresses_tried: number;
  devices_answered: number;
  probes_sent: number;
};

export type AttackStep = "scan" | "password" | "files" | "token";
export type Scenario = "guest" | "outbound";

export type Attacker = {
  ready: Record<AttackStep, boolean>;
  log: { step: AttackStep; ts: string; lines: { text: string; event: number | null }[] }[];
};

export type Incident = {
  number: number;
  title: string;
  sources: string[];
  targets: string[];
  opened_at: string;
  updated_at: string;
  score: number;
  added_points: number;
  minimum_score: number;
  severity: "critical" | "high" | "alert" | "monitor";
  inputs: {
    rule: string;
    title: string;
    when: string;
    weight: number;
    seen: boolean;
    points: number;
    events: number[];
    event_count: number;
  }[];
  timeline: {
    ts: string;
    rule: string;
    src_ip: string;
    dst_ip: string | null;
    text: string;
    events: number[];
    event_count: number;
  }[];
  timeline_omitted: number;
};

export type Honeytoken = {
  number: number;
  hint: string;
  source_ip: string;
  path: string;
  event: number;
  created_at: string;
  uses: number[];
};

export type LabState = {
  generation: number;
  expires_at: string;
  home: HomeDevice[];
  devices: Device[];
  last_scan: Scan | null;
  incidents: Incident[];
  honeytokens: Honeytoken[];
  attacker: Attacker;
  events: GatewayEvent[];
};

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

async function call<T>(method: string, path: string, token?: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";

  const response = await fetch(`${API_URL}${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    cache: "no-store",
    signal: AbortSignal.timeout(90_000),
  });
  const data = await response.json().catch(() => null);
  if (!response.ok || data === null) {
    const error = data?.error;
    throw new ApiError(
      response.status,
      error?.code ?? "unreachable",
      error?.message ?? "The lab server did not answer properly.",
    );
  }
  return data as T;
}

export const api = {
  create: () => call<{ token: string; state: LabState }>("POST", "/api/session"),
  state: (token: string, after: number) => call<LabState>("GET", `/api/state?after=${after}`, token),
  scan: (token: string, after: number) => call<LabState>("POST", `/api/scan?after=${after}`, token),
  attack: (token: string, after: number, step: AttackStep) =>
    call<LabState>("POST", `/api/attack/${step}?after=${after}`, token),
  scenario: (token: string, after: number, name: Scenario) =>
    call<LabState>("POST", `/api/scenario/${name}?after=${after}`, token),
  reset: (token: string) => call<LabState>("POST", "/api/session/reset", token),
  event: (token: string, seq: number) => call<GatewayEvent>("GET", `/api/events/${seq}`, token),
  connect: (token: string, after: number, key: string, connected: boolean) =>
    call<LabState>("POST", `/api/home/${encodeURIComponent(key)}/connection?after=${after}`, token, {
      connected,
    }),
};
