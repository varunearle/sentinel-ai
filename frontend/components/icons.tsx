// Plain line icons on a 24 by 24 grid.
const PATHS: Record<string, string> = {
  attacker: "M5 5h14v10H5zM2 19h20M9 19l1-2h4l1 2",
  owner_phone: "M7 2h10v20H7zM11 18.5h2",
  guest_phone: "M7 2h10v20H7zM11 18.5h2",
  internet: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18",
  camera: "M3 7h12v10H3zM15 11l6-3v8l-6-3",
  decoy_camera: "M3 7h12v10H3zM15 11l6-3v8l-6-3M6 10l6 4M12 10l-6 4",
  lock: "M5 11h14v10H5zM8 11V7a4 4 0 0 1 8 0v4M12 15v2",
  bulb: "M9 18h6M10 21h4M12 3a6 6 0 0 0-3.5 10.9V16h7v-2.1A6 6 0 0 0 12 3z",
  speaker: "M6 2h12v20H6zM12 11a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 5.5v1",
  hub: "M3 13h18v7H3zM7 16.5h.5M11 16.5h.5M8 13V6M16 13V6",
  key: "M8 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 12h9M18 12v3M21 12v3",
};

export const iconPath = (name: string) => PATHS[name] ?? PATHS.hub;
