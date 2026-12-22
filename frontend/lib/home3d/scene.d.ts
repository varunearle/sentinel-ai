import type { Route, Scan, SceneState } from "./input";

export type View = "house" | "camera" | "decoy_camera" | "compare";
export type Options = { quick: boolean; night: boolean; roof: boolean; showNet: boolean; quality: "auto" | "low" | "high" };

export type Scene = {
  sync(state: SceneState): void;
  /** Moves to a room or a device. */
  go(place: string, instant?: boolean): void;
  view(view: View): void;
  traffic(route: Route | null): void;
  scan(scan: Scan | null): void;
  openDoor(ms: number): void;
  select(key: string): void;
  options(options: Options): void;
  dispose(): void;
};

/** Throws when the browser has no WebGL. */
export function initScene(
  container: HTMLElement,
  panelCanvas: HTMLCanvasElement,
  onSelect: (key: string) => void,
  onFailure: () => void,
): Scene;
