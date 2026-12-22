import type { Wiring } from "./board";

export const DEVICE_BOARDS = ["lock", "bulb", "camera", "decoy_camera"] as const;
export type DeviceBoard = (typeof DEVICE_BOARDS)[number];
export type BoardId = DeviceBoard | "panel";
export const ALL_BOARDS: readonly BoardId[] = [...DEVICE_BOARDS, "panel"];

const LCD = { rs: 12, e: 11, d: [5, 4, 3, 2] } as const;

/** Which part sits on which pin. The same pins as in firmware/<name>/<name>.ino. */
export const WIRING: Record<BoardId, Wiring> = {
  lock: { servo: 9, buzzer: 10, lcd: LCD, leds: { green: 7, red: 8 } },
  bulb: { leds: { lamp: 9 } },
  camera: { leds: { light: 13 } },
  decoy_camera: { leds: { light: 13 } },
  panel: { lcd: LCD, leds: { green: 6, amber: 7, red: 8 } },
};
