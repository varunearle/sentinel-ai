import type { AttackStep, LabState } from "./api";
import { nodeOf } from "./flows";

/** What a step did, from the lines the server logged. It names the device that really answered. */
export function resultOf(step: AttackStep, lab: LabState): string | null {
  const entry = lab.attacker.log.findLast((e) => e.step === step);
  if (!entry) return null;
  const matching = (pattern: RegExp) => entry.lines.filter((l) => pattern.test(l.text));
  if (step === "scan") {
    const found = matching(/ answered: /).length;
    return found ? `${found} ${found === 1 ? "device" : "devices"} answered` : "nothing answered";
  }
  if (step === "password") {
    const open = matching(/ accepted a factory default password/).map((line) =>
      nodeOf(line.diverted_to ?? line.text.split(" ")[0], lab.home),
    );
    const real = open.some((key) => key !== "decoy_camera");
    if (open.length === 0) return "no device let the attacker in";
    if (!real) return "only the fake camera let the attacker in";
    return open.includes("decoy_camera") ? "the real and the fake camera let the attacker in" : "the real camera let the attacker in";
  }
  if (step === "files") return matching(/^lock_token = /m).length ? "the fake camera gave out a fake key" : "no key found";
  if (matching(/ accepted the token/).length) return "the lock accepted the key";
  if (matching(/ rejected the token/).length) return "the lock refused the key";
  const stopped = entry.lines.some((l) => lab.events.some((e) => e.seq === l.event && e.decision === "block"));
  return stopped ? "the gateway stopped the key" : "the lock could not be reached";
}
