import type { LabState } from "./api";

// Checks the shape of what the server sends, so a broken answer becomes an error
// message instead of a crash or a wrong picture. Text is never trusted: React
// escapes it, and nothing here is put on the page as HTML.

type Row = Record<string, unknown>;

const isRow = (v: unknown): v is Row => typeof v === "object" && v !== null && !Array.isArray(v);
const text = (v: unknown) => typeof v === "string";
const number = (v: unknown) => typeof v === "number" && Number.isFinite(v);
const flag = (v: unknown) => typeof v === "boolean";
const textOrNull = (v: unknown) => v === null || text(v);
const rowOrNull = (v: unknown) => v === null || isRow(v);
const has =
  (fields: Record<string, (v: unknown) => boolean>) =>
  (v: unknown): boolean =>
    isRow(v) && Object.entries(fields).every(([name, ok]) => ok(v[name]));
const listOf = (ok: (v: unknown) => boolean) => (v: unknown) => Array.isArray(v) && v.every(ok);

const claims = listOf(has({ text, events: listOf(number) }));

export const isLabState = has({
  generation: number,
  reset_at: textOrNull,
  expires_at: text,
  home: listOf(
    has({ key: text, label: text, ip: text, connected: flag, real_ip: (v) => v === undefined || textOrNull(v) }),
  ),
  devices: listOf(
    has({
      mac: text,
      ip: text,
      type: text,
      decoy: flag,
      registered: flag,
      answered_last_scan: flag,
      check_failed: flag,
      checks: listOf(has({ id: text, title: text, severity: text, result: text, evidence: text, fix: text, events: listOf(number) })),
      clues: listOf(has({ kind: text, text, events: listOf(number) })),
      services: listOf(has({ port: number, tls: flag, events: listOf(number) })),
    }),
  ),
  last_scan: (v) =>
    v === null ||
    has({ number, duration_ms: number, addresses_tried: number, devices_answered: number, probes_sent: number })(v),
  device_check: has({ status: text, problems: (v) => v === null || number(v) }),
  incidents: listOf(
    has({
      number,
      title: text,
      sources: listOf(text),
      updated_at: text,
      score: number,
      severity: text,
      inputs: listOf(has({ rule: text, title: text, seen: flag, weight: number, events: listOf(number) })),
      timeline: listOf(has({ ts: text, rule: text, src_ip: text, decision: text, answered_by: textOrNull, auth: text, text, events: listOf(number), event_count: number })),
    }),
  ),
  honeytokens: listOf(has({ number, event: number, uses: listOf(number) })),
  actions: listOf(
    has({
      id: text,
      number,
      kind: text,
      status: text,
      source_ip: text,
      household: flag,
      approved: flag,
      score: number,
      created_at: text,
      enforced_at: textOrNull,
      expires_at: textOrNull,
      ended_at: textOrNull,
      checks: listOf(has({ event: number, passed: flag, expected: text, actual: text })),
      timing: rowOrNull,
    }),
  ),
  audit: listOf(has({ number, ts: text, actor: text, step: text, text, events: listOf(number) })),
  agent: has({ ai: textOrNull, unavailable: textOrNull }),
  investigations: listOf(
    has({
      incident: number,
      made_by: (v) => v === "ai" || v === "rules",
      summary: claims,
      timeline: claims,
      uncertain: claims,
      affected_devices: claims,
      steps: listOf(has({ phase: text, text, events: listOf(number) })),
      review: has({ policy: text, accepted: flag, reason: text }),
    }),
  ),
  attacker: has({
    ready: has({ scan: flag, password: flag, files: flag, token: flag }),
    log: listOf(has({ step: text, ts: text, lines: listOf(has({ text })) })),
  }),
  live: (v) => v === undefined || has({ address: text, port_base: number, refused: listOf(text), camera: has({ status: text }) })(v),
  events: listOf(has({ seq: number, ts: text, origin: text, src_ip: text, dst_ip: text, decision: text })),
}) as (v: unknown) => v is LabState;
