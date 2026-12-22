// Typed client for the lab API. The token goes in a header, never in a URL.

import { readBoards, type Boards } from "./boards/queue";
import { isLabState } from "./check";

export const API_URL = (process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000").replace(/\/+$/, "");

export type HomeDevice = {
  key: string;
  label: string;
  ip: string;
  connected: boolean;
  /** Live mode only: the address this computer really has on the network. */
  real_ip?: string | null;
};

/** Only there when real computers send the traffic. */
export type LiveInfo = {
  /** What to open on the other laptop. */
  address: string;
  /** Port base + N stands for home address 10.20.0.N. */
  port_base: number;
  /** Computers that got no answer because both places are taken. */
  refused: string[];
  /** The real webcam: off, live (real frames), or test (on, no camera to read). */
  camera: { status: "off" | "live" | "test" };
};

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
  check_failed: boolean;
  first_seen: string;
  last_seen: string;
  checks: Check[];
};

export type GatewayEvent = {
  seq: number;
  ts: string;
  origin: "scanner" | "home" | "verifier";
  src_ip: string;
  dst_ip: string;
  protocol: "ping" | "connect" | "http";
  port: number | null;
  tls: boolean | null;
  method: string | null;
  path: string | null;
  username: string | null;
  auth: "none" | "accepted" | "rejected";
  outcome: "answered" | "timeout" | "closed" | "tls_failed" | "blocked";
  decision: "allow" | "divert" | "block";
  diverted_to: string | null;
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
export type Scenario = "guest" | "outbound" | "phone" | "door";
export type Decision = "approve" | "reject" | "undo";

export type Attacker = {
  ready: Record<AttackStep, boolean>;
  log: { step: AttackStep; ts: string; lines: { text: string; event: number | null; diverted_to: string | null }[] }[];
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
    /** The device that was asked for. The gateway can let another one answer. */
    dst_ip: string | null;
    decision: "allow" | "divert" | "block" | "mixed";
    answered_by: string | null;
    auth: "none" | "accepted" | "rejected";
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

export type Action = {
  id: string;
  number: number;
  kind: "divert" | "block";
  source_ip: string;
  household: boolean;
  approved: boolean;
  score: number;
  created_at: string;
  status: "pending_approval" | "unconfirmed" | "active" | "rejected" | "undone" | "expired" | "replaced";
  enforced_at: string | null;
  expires_at: string | null;
  ended_at: string | null;
  stopped: number;
  checks: { event: number; ts: string; expected: string; actual: string; passed: boolean }[];
  timing: { clock: string; token_event: number; enforced_ms: number; confirmed_ms: number } | null;
};

export type AuditEntry = {
  number: number;
  ts: string;
  actor: string;
  action: number | null;
  kind: string | null;
  source_ip: string | null;
  step: string;
  text: string;
  events: number[];
};

export type Claim = { text: string; events: number[] };

export type Investigation = {
  incident: number;
  made_by: "ai" | "rules";
  model: string | null;
  ai_note: string | null;
  ai_running: boolean;
  evidence_until: string;
  started_at: string;
  duration_ms: number;
  steps: { phase: "observe" | "investigate"; tool: string | null; text: string; events: number[] }[];
  summary: Claim[];
  timeline: Claim[];
  affected_devices: (Claim & { ip: string })[];
  confidence: "low" | "medium" | "high";
  uncertain: Claim[];
  recommended_action: string;
  target_ip: string;
  review: { policy: string; accepted: boolean; reason: string };
};

/** The check of all devices that every new home gets by itself. */
export type DeviceCheck = {
  status: "not_run" | "done" | "partial" | "failed";
  at: string | null;
  /** Without the fake camera. Null when there is no result, which is not the same as none found. */
  problems: number | null;
};

export type LabState = {
  generation: number;
  reset_at: string | null;
  expires_at: string;
  home: HomeDevice[];
  devices: Device[];
  last_scan: Scan | null;
  device_check: DeviceCheck;
  incidents: Incident[];
  honeytokens: Honeytoken[];
  actions: Action[];
  audit: AuditEntry[];
  agent: { ai: string | null; unavailable: string | null };
  investigations: Investigation[];
  attacker: Attacker;
  live?: LiveInfo;
  events: GatewayEvent[];
  /** For the virtual hardware only. Null when the server has none, and then only the boards are missing. */
  boards: Boards | null;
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

/** A lab state, checked before any component reads it. */
async function callState(method: string, path: string, token: string, body?: unknown): Promise<LabState> {
  return checked(await call<unknown>(method, path, token, body));
}

function checked(state: unknown): LabState {
  if (!isLabState(state)) {
    throw new ApiError(502, "bad_answer", "The lab server sent an answer this page cannot read.");
  }
  return { ...state, boards: readBoards(state.boards) };
}

export const api = {
  create: async () => {
    const created = await call<{ token?: unknown; state?: unknown }>("POST", "/api/session");
    if (typeof created.token !== "string") checked(null);
    return { token: created.token as string, state: checked(created.state) };
  },
  state: (token: string, after: number) => callState("GET", `/api/state?after=${after}`, token),
  scan: (token: string, after: number) => callState("POST", `/api/scan?after=${after}`, token),
  attack: (token: string, after: number, step: AttackStep) =>
    callState("POST", `/api/attack/${step}?after=${after}`, token),
  scenario: (token: string, after: number, name: Scenario) =>
    callState("POST", `/api/scenario/${name}?after=${after}`, token),
  reset: (token: string) => callState("POST", "/api/session/reset", token),
  event: (token: string, seq: number) => call<GatewayEvent>("GET", `/api/events/${seq}`, token),
  decide: (token: string, after: number, id: string, decision: Decision) =>
    callState("POST", `/api/actions/${id}/${decision}?after=${after}`, token),
  investigate: (token: string, after: number, incident: number) =>
    callState("POST", `/api/incidents/${incident}/investigate?after=${after}`, token),
  audit: (token: string) => call<{ entries: AuditEntry[] }>("GET", "/api/audit", token),
  connect: (token: string, after: number, key: string, connected: boolean) =>
    callState("POST", `/api/home/${encodeURIComponent(key)}/connection?after=${after}`, token, {
      connected,
    }),
  camera: (token: string, after: number, on: boolean) =>
    callState("POST", `/api/live/camera?after=${after}`, token, { on }),
};
