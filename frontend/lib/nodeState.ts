import type { LabState } from "./api";
import { inForce, isPending } from "./story";

export type NodeState = { note: string; mark: "" | "blocked" | "diverted" | "waiting" | "off" };

/** How a device stands with the gateway, for the 2D map and the 3D home. */
export function stateOf(key: string, lab: LabState): NodeState {
  const device = lab.home.find((d) => d.key === key);
  if (!device) return { note: "Outside the home", mark: "" };
  const own = lab.actions.filter((a) => a.source_ip === device.ip);
  if (own.some(isPending)) return { note: "Waiting for you", mark: "waiting" };
  const active = own.find(inForce);
  if (active?.status === "unconfirmed") return { note: "Not confirmed", mark: "waiting" };
  if (active?.kind === "block") return { note: "Blocked", mark: "blocked" };
  if (!device.connected) return { note: "Not connected", mark: "off" };
  if (active) return { note: "Diverted", mark: "diverted" };
  return { note: "", mark: "" };
}
