import type { Action, Incident, LabState } from "./api";
import { clockTime, isProbe, labelOf } from "./describe";

// Says what just happened, from stored incidents, events and actions only.

export type Tone = "quiet" | "watch" | "threat" | "handled" | "decision";
export type Story = { happened: string; detected: string; did: string; tone: Tone; incident: Incident | null };

type Moment = { at: number; source: string; text: string; weight: number };

const LOGIN_RULES = ["failed_logins", "slow_guessing", "shared_guessing"];
const SAME_MOMENT_MS = 1000;
const SUBJECT: Record<string, string> = {
  attacker: "The attacker",
  owner_phone: "The owner's phone",
  guest_phone: "The guest's phone",
};
const lower = (label: string) => label.charAt(0).toLowerCase() + label.slice(1);

export function subject(ip: string, lab: LabState): string {
  const device = lab.home.find((d) => d.ip === ip);
  if (!device) return "An unknown device";
  // Nothing is known about a real computer, so it is not called an attacker.
  if (lab.live && device.label.startsWith("Unknown")) return device.label;
  return SUBJECT[device.key] ?? `The ${lower(labelOf(device))}`;
}

export function target(ip: string | null, lab: LabState): string {
  const device = lab.home.find((d) => d.ip === ip);
  return device ? `the ${lower(labelOf(device))}` : "an unknown address";
}

function incidentMoments(incident: Incident, lab: LabState): Moment[] {
  const newest = Date.parse(incident.updated_at);
  return incident.timeline.flatMap((entry) => {
    const who = subject(entry.src_ip, lab);
    const what = target(entry.dst_ip, lab);
    const tookKey = lab.honeytokens.some((t) => entry.events.includes(t.event));
    let [text, weight] = [`${who} made an unexpected request to ${what}.`, 2];
    const login = /^Login/.test(entry.text);
    if (entry.decision === "block") [text, weight] = [`${who} tried again, and the gateway stopped the request.`, 9];
    else if (entry.rule === "token_reuse") [text, weight] = [`${who} used the fake key (honeytoken) on ${what}.`, 9];
    else if (tookKey) [text, weight] = [`${who} opened the fake camera's files and took a fake key (honeytoken).`, 8];
    else if (entry.decision === "divert")
      [text, weight] = [
        entry.answered_by
          ? `${who} asked for the real camera, and the fake camera (decoy) answered instead.`
          : `${who} asked for the real camera, was sent to the fake camera (decoy), and got no answer.`,
        6,
      ];
    else if (entry.rule === "decoy_contact" && login && entry.auth === "accepted")
      [text, weight] = [`${who} logged in to the fake camera (decoy) with a default password.`, 7];
    else if (entry.rule === "decoy_contact") [text, weight] = [`${who} opened the fake camera (decoy).`, 6];
    else if (LOGIN_RULES.includes(entry.rule)) [text, weight] = [`${who} tried several wrong passwords.`, 5];
    else if (isProbe(entry.rule)) [text, weight] = [`${who} searched the home for devices.`, 4];
    else if ((entry.rule === "outbound" || entry.rule === "repeated_outbound"))
      [text, weight] = [`${who} contacted an internet server it does not normally use.`, 4];
    else if (login && entry.auth === "accepted")
      [text, weight] = [`${who} logged in to ${what} with a default password.`, 6];
    else if (login && entry.auth === "rejected") [text, weight] = [`${who} typed a wrong password on ${what}.`, 3];
    // A long entry carries only its first time. The newest one ends with the incident.
    const last = entry === incident.timeline.at(-1);
    return [{ at: last ? newest : Date.parse(entry.ts), source: entry.src_ip, text, weight }];
  });
}

function stoppedMoments(lab: LabState): Moment[] {
  const event = lab.events.findLast((e) => e.origin === "home" && e.decision !== "allow");
  if (!event) return [];
  const who = subject(event.src_ip, lab);
  const text =
    event.decision === "block"
      ? `${who} tried again, and the gateway stopped the request.`
      : event.outcome === "answered"
        ? `${who} asked for the real camera, and the fake camera (decoy) answered instead.`
        : `${who} asked for the real camera, was sent to the fake camera (decoy), and got no answer.`;
  // What an attacker tries after a block matters less than that it was stopped.
  return [{ at: Date.parse(event.ts), source: event.src_ip, text, weight: event.decision === "block" ? 9.5 : 1 }];
}

function actionMoments(lab: LabState): Moment[] {
  return lab.actions.flatMap((action) => {
    const it = action.kind === "block" ? "block" : "diversion";
    const said: Partial<Record<Action["status"], string>> = {
      undone: `The owner ended the ${it}.`,
      rejected: `The owner said no to the ${it}.`,
      expired: `The 15 minutes are over, so the ${it} ended.`,
    };
    const text = said[action.status];
    if (text && action.ended_at) return [{ at: Date.parse(action.ended_at), source: action.source_ip, text, weight: 10 }];
    if (action.approved && action.enforced_at)
      return [{ at: Date.parse(action.enforced_at), source: action.source_ip, text: `The owner approved the ${it}.`, weight: 10 }];
    return [];
  });
}

export const inForce = (a: Action) => a.status === "active" || a.status === "unconfirmed";
export const isPending = (a: Action) => a.status === "pending_approval";

function whatWasDone(source: string, incident: Incident | null, lab: LabState): { did: string; tone: Tone } {
  const actions = lab.actions.filter((a) => a.source_ip === source);
  const pending = actions.find(isPending);
  if (pending)
    return {
      did: `SENTINEL changed nothing. It needs the owner to approve or reject a ${pending.kind === "block" ? "block" : "diversion"}.`,
      tone: "decision",
    };
  const active = actions.find(inForce);
  if (active && active.status === "unconfirmed")
    return { did: `SENTINEL set a ${active.kind}, but its own test has not confirmed it.`, tone: "threat" };
  if (active?.kind === "block") {
    const whom = active.household ? "this device" : "the unknown device";
    return { did: `SENTINEL blocked ${whom} for 15 minutes, until ${clockTime(active.expires_at ?? "")}.`, tone: "handled" };
  }
  if (active)
    return { did: "SENTINEL now sends this device's camera requests to the fake camera.", tone: "handled" };
  if (actions.some((a) => a.status === "rejected")) return { did: "SENTINEL left the device connected.", tone: "watch" };
  if (actions.length > 0) return { did: "Nothing is blocked or diverted for this device now.", tone: "watch" };
  if (incident && incident.score >= 25) return { did: "SENTINEL raised an alert and keeps watching.", tone: "threat" };
  return { did: "The score is low, so SENTINEL only watches.", tone: "watch" };
}

const PLAIN_SIGNAL: Record<string, string> = {
  token_reuse: "fake key used",
  decoy_contact: "fake camera opened",
  scanning: "device search",
  failed_logins: "many wrong passwords",
  outbound: "unknown internet server",
  slow_scan: "slow device search",
  shared_scan: "device search shared by several devices",
  slow_guessing: "slow password guessing",
  shared_guessing: "password guessing shared by several devices",
  repeated_outbound: "repeated contact with an unknown server",
  stored_files: "stored files opened",
  unexpected: "unusual contacts",
};
export const seenSignals = (incident: Incident) =>
  incident.inputs.filter((i) => i.seen).map((i) => PLAIN_SIGNAL[i.rule] ?? i.title.toLowerCase());

export function tellStory(lab: LabState): Story {
  const moments = [
    ...lab.incidents.flatMap((i) => incidentMoments(i, lab)),
    ...stoppedMoments(lab),
    ...actionMoments(lab),
  ];
  if (moments.length === 0) {
    return {
      happened: "The home is quiet.",
      detected: "SENTINEL checks every request and sees only normal traffic.",
      did: "No action is needed.",
      tone: "quiet",
      incident: null,
    };
  }
  // One step makes many events at once. The one that says most speaks for them.
  const newest = Math.max(...moments.map((m) => m.at));
  const now = moments
    .filter((m) => newest - m.at <= SAME_MOMENT_MS)
    .reduce((best, m) => (m.weight > best.weight || (m.weight === best.weight && m.at > best.at) ? m : best));
  const incident = lab.incidents.find((i) => i.sources.includes(now.source)) ?? null;
  const detected = incident
    ? `Detected: ${seenSignals(incident).join(", ")}. Risk score ${incident.score} of 100.`
    : "No incident is linked to this.";
  return { happened: now.text, detected, incident, ...whatWasDone(now.source, incident, lab) };
}

/** The incident with the highest score. The newest one wins a tie. */
export const worstIncident = (lab: LabState): Incident | null =>
  lab.incidents.reduce<Incident | null>(
    (worst, i) => (!worst || i.score > worst.score || (i.score === worst.score && i.updated_at > worst.updated_at) ? i : worst),
    null,
  );
