import type { Flow, FlowKind } from "./flows";

// Where things sit on the map. The gateway is a wall in the middle: every line
// has to enter it, and a blocked one ends there.

export type Box = { x: number; y: number; w: number; h: number };
export type Layout = { width: number; height: number; wall: Box; nodes: Record<string, Box>; narrow: boolean };

const LEFT = ["attacker", "owner_phone", "guest_phone", "internet"];
const RIGHT = ["camera", "decoy_camera", "lock", "bulb", "speaker", "hub"];

function build(width: number, nodeWidth: number, wallWidth: number, narrow = false): Layout {
  const node = { w: nodeWidth, h: narrow ? 60 : 44 };
  const wall = { x: (width - wallWidth) / 2, w: wallWidth };
  const row = narrow ? 70 : 49;
  const top = narrow ? 32 : 28;
  const height = top + row * RIGHT.length - (row - node.h) + 2;
  const nodes: Record<string, Box> = {};
  RIGHT.forEach((key, i) => {
    nodes[key] = { x: width - node.w - 1, y: top + 1 + i * row, ...node };
  });
  LEFT.forEach((key, i) => {
    nodes[key] = { x: 1, y: top + 1 + (i * row * (RIGHT.length - 1)) / (LEFT.length - 1), ...node };
  });
  const box = { ...wall, y: 1, h: height - 2 };
  nodes.gateway = box;
  return { width, height, wall: box, nodes, narrow };
}

export const WIDE = build(940, 236, 130);
/** Beside the virtual lock there is less room, so the lines get shorter and the text stays readable. */
export const TIGHT = build(740, 212, 76);
export const NARROW = build(360, 116, 46, true);

// Each kind has its own height at a device and its own lane in the wall, so lines never cover each other.
const OFFSET: Record<FlowKind, number> = { normal: -14, suspicious: 0, diverted: 8, blocked: 0 };
const LANE: Record<FlowKind, number> = { normal: 0.25, suspicious: 0.5, diverted: 0.75, blocked: 0.5 };

export type Line = { d: string; end: { x: number; y: number }; label: { x: number; y: number } };

export function lineFor(flow: Flow, layout: Layout): Line | null {
  const { wall, nodes } = layout;
  const from = nodes[flow.from];
  const to = nodes[flow.to];
  if (!from || !to || flow.from === flow.to) return null;
  const isLeft = (box: Box) => box.x < wall.x;
  const middle = (box: Box) => box.y + box.h / 2 + OFFSET[flow.kind];
  const edge = (box: Box) => (isLeft(box) ? box.x + box.w : box.x);
  const lane = wall.x + wall.w * LANE[flow.kind];

  if (flow.from === "gateway") {
    const end = { x: edge(to) + (isLeft(to) ? 4 : -4), y: middle(to) };
    return { d: `M ${isLeft(to) ? wall.x : wall.x + wall.w} ${end.y} H ${end.x}`, end, label: end };
  }
  const start = { x: edge(from), y: middle(from) };
  const gapMiddle = (start.x + (isLeft(from) ? wall.x : wall.x + wall.w)) / 2;
  const label = { x: gapMiddle, y: start.y };
  if (flow.kind === "blocked") {
    const end = { x: isLeft(from) ? wall.x - 5 : wall.x + wall.w + 5, y: start.y };
    return { d: `M ${start.x} ${start.y} H ${end.x}`, end, label };
  }
  const end = { x: edge(to) + (isLeft(to) ? 4 : -4), y: middle(to) };
  return { d: `M ${start.x} ${start.y} H ${lane} V ${end.y} H ${end.x}`, end, label };
}
