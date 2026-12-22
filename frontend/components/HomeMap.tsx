"use client";

import dynamic from "next/dynamic";
import { useCallback, useEffect, useMemo, useState } from "react";
import type { LabState } from "@/lib/api";
import { clockTime, labelOf } from "@/lib/describe";
import { flowsFrom, kindOf, lastIncidentTraffic, LIVE_MS, type Flow, type FlowKind } from "@/lib/flows";
import { lineFor, NARROW, TIGHT, WIDE, type Layout } from "@/lib/mapLayout";
import type { DemoState } from "@/lib/demo";
import { stateOf } from "@/lib/nodeState";
import { inForce, isPending } from "@/lib/story";
import type { Arrival } from "@/lib/useLab";
import { iconPath } from "./icons";

type Props = { lab: LabState; arrivals: Arrival[]; now: number; live: boolean; tight: boolean; demo: DemoState };

/** Three.js is large, so nothing of it loads before the visitor asks for 3D. */
const Home3D = dynamic(() => import("./Home3D").catch(() => ({ default: NotLoaded })), {
  ssr: false,
  loading: () => <p className="home3d-wait">Building the house</p>,
});

function NotLoaded({ onFail }: { onFail: () => void }) {
  useEffect(onFail, [onFail]);
  return null;
}

const KINDS: { kind: FlowKind; label: string }[] = [
  { kind: "normal", label: "Normal" },
  { kind: "suspicious", label: "Suspicious" },
  { kind: "diverted", label: "Sent to the fake camera" },
  { kind: "blocked", label: "Blocked" },
];

function useNarrow(): boolean {
  const [narrow, setNarrow] = useState(false);
  useEffect(() => {
    const query = window.matchMedia("(max-width: 640px)");
    const update = () => setNarrow(query.matches);
    update();
    query.addEventListener("change", update);
    return () => query.removeEventListener("change", update);
  }, []);
  return narrow;
}

function Device({ id, lab, layout }: { id: string; lab: LabState; layout: Layout }) {
  const box = layout.nodes[id];
  const device = lab.home.find((d) => d.key === id);
  const name = device ? labelOf(device) : "Internet";
  const { note, mark } = stateOf(id, lab);
  const { narrow } = layout;
  // Long names take two lines on a phone.
  const split = narrow && name.length > 13 ? name.lastIndexOf(" ") : -1;
  const lines = split > 0 ? [name.slice(0, split), name.slice(split + 1)] : [name];
  const second = narrow ? note || device?.ip : [note, device?.ip].filter(Boolean).join(", ");
  const x = narrow ? 8 : 46;
  return (
    <g transform={`translate(${box.x} ${box.y})`} className={`node ${mark} ${id === "decoy_camera" ? "decoy" : ""}`}>
      <rect width={box.w} height={box.h} rx={4} />
      {!narrow && <path className="icon" d={iconPath(id)} transform="translate(12 10)" />}
      {lines.map((line, i) => (
        <text key={line} x={x} y={narrow ? 19 + i * 15 : 18} className="name">
          {line}
        </text>
      ))}
      <text x={x} y={narrow ? (lines.length > 1 ? 51 : 38) : 36} className="note">
        {second}
      </text>
    </g>
  );
}

function labelFor(kind: FlowKind, count: number, usesFakeKey: boolean): string {
  if (usesFakeKey) return kind === "blocked" ? "Fake key stopped" : "Fake key used";
  if (kind === "diverted") return `${count} diverted`;
  return `${count} ${count === 1 ? "request" : "requests"}${kind === "blocked" ? " stopped" : ""}`;
}

function Wire({ flow, layout, faded, label }: { flow: Flow; layout: Layout; faded: boolean; label: string }) {
  const line = lineFor(flow, layout);
  if (!line) return null;
  const { x, y } = line.end;
  return (
    <g className={`wire ${flow.kind} ${faded ? "faded" : "moving"}`} data-flow={flow.id} data-events={flow.events.length}>
      <path d={line.d} markerEnd={flow.kind === "blocked" ? undefined : `url(#arrow-${flow.kind})`} />
      {flow.kind === "blocked" && <path className="stop" d={`M ${x} ${y - 11} V ${y + 11}`} />}
      {label && !layout.narrow && (
        <text x={line.label.x} y={line.label.y + (flow.kind === "diverted" ? 18 : 24)}>
          {label}
        </text>
      )}
    </g>
  );
}

/** One label per source. It counts the requests of each kind together. */
function withLabels(flows: Flow[]): { flow: Flow; label: string }[] {
  const seen = new Set<string>();
  return flows.map((flow) => {
    if (flow.kind === "normal" || seen.has(flow.from)) return { flow, label: "" };
    seen.add(flow.from);
    const parts = KINDS.filter((k) => k.kind !== "normal").flatMap(({ kind }) => {
      const same = flows.filter((f) => f.from === flow.from && f.kind === kind);
      if (same.length === 0) return [];
      return [labelFor(kind, same.flatMap((f) => f.events).length, same.some((f) => f.usesFakeKey))];
    });
    // The fake key is the news. The counts are in the Gateway Log.
    return { flow, label: parts.find((p) => p.startsWith("Fake key")) ?? parts.join(", ") };
  });
}

export function HomeMap({ lab, arrivals, now, live, tight, demo }: Props) {
  const [in3d, setIn3d] = useState(false);
  const [failed3d, setFailed3d] = useState(false);
  const fail3d = useCallback(() => {
    setIn3d(false);
    setFailed3d(true);
  }, []);
  const show3d = () => {
    setFailed3d(false);
    setIn3d(true);
  };
  const narrow = useNarrow();
  const layout = narrow ? NARROW : tight ? TIGHT : WIDE;
  const recent = arrivals.filter((a) => now - a.at < LIVE_MS);
  const recentKey = recent.map((a) => a.from).join();

  const { current, earlier, earlierAt } = useMemo(() => {
    const isRecent = (seq: number) => recent.some((a) => seq >= a.from && seq <= a.to);
    const last = lastIncidentTraffic(lab.events, lab);
    const lastSeqs = new Set(last.map((e) => e.seq));
    const shown = last.filter((e) => !isRecent(e.seq));
    return {
      // Of unusual traffic only the newest burst, so two attack steps never mix.
      current: flowsFrom(
        lab.events.filter((e) => isRecent(e.seq) && (kindOf(e, lab.incidents) === "normal" || lastSeqs.has(e.seq))),
        lab,
      ),
      earlier: shown.length === last.length ? flowsFrom(shown, lab) : [],
      earlierAt: shown.at(-1)?.ts ?? null,
    };
    // `recent` is a new list every second. Its key says when it really changed.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lab, recentKey]);

  const unusual = current.filter((f) => f.kind !== "normal");
  const caption = !live
    ? "Not live. This is the last state the server sent."
    : unusual.length > 0
      ? "Live: security traffic is passing the gateway now."
      : current.length > 0
        ? `Live: normal traffic only.${earlier.length > 0 ? " Pale lines show the last incident traffic" : ""}`
        : `Idle: no request in the last ${LIVE_MS / 1000} seconds.${earlier.length > 0 ? " Pale lines show the last incident traffic" : ""}`;
  const names = Object.keys(layout.nodes).filter((key) => key !== "gateway");
  const sayFlows = (flows: Flow[]) =>
    flows.map((f) => {
      const say = (key: string) => {
        const device = lab.home.find((d) => d.key === key);
        return device ? labelOf(device) : key === "internet" ? "the internet" : "SENTINEL gateway";
      };
      return `${say(f.from)} to ${say(f.to)}: ${KINDS.find((k) => k.kind === f.kind)?.label.toLowerCase()}`;
    });
  const states = lab.home.flatMap((d) => {
    const mine = lab.actions.filter((a) => a.source_ip === d.ip);
    const block = mine.find((a) => inForce(a) && a.kind === "block");
    if (block) return [`${labelOf(d)} is blocked`];
    if (mine.some(isPending)) return [`${labelOf(d)} waits for your decision`];
    if (mine.some(inForce)) return [`${labelOf(d)} is diverted`];
    return d.connected ? [] : [`${labelOf(d)} is not connected`];
  });
  const spoken = [
    ...(live ? [] : ["Not live"]),
    ...states,
    ...(current.length > 0 ? sayFlows(current) : ["No traffic at this moment"]),
    ...sayFlows(earlier).map((line) => `Earlier: ${line}`),
  ].join(". ");

  return (
    <section className={`map ${live ? "" : "stale"} ${in3d ? "in-3d" : ""}`} aria-labelledby="map-title">
      <div className="bar">
        <h2 id="map-title">Smart home security map</h2>
        <div className="map-view" role="group" aria-label="Map view">
          <button type="button" aria-pressed={!in3d} onClick={() => setIn3d(false)}>
            2D map
          </button>
          <button type="button" aria-pressed={in3d} onClick={show3d}>
            3D home
          </button>
        </div>
        <ul className="legend" aria-label="Line types">
          {KINDS.map(({ kind, label }) => (
            <li key={kind} className={`wire ${kind}`}>
              <svg width="30" height="12" aria-hidden="true">
                <path d={kind === "blocked" ? "M0 6 H25" : "M0 6 H29"} />
                {kind === "blocked" && <path className="stop" d="M26 0 V12" />}
              </svg>
              {label}
            </li>
          ))}
        </ul>
      </div>
      {in3d ? (
        <>
          <Home3D lab={lab} arrivals={arrivals} now={now} live={live} demo={demo} onFail={fail3d} />
          <p className="hidden">{spoken}.</p>
        </>
      ) : (
        <>
          <svg
            viewBox={`0 0 ${layout.width} ${layout.height}`}
            role="img"
            aria-label={`Every request goes through the SENTINEL gateway. ${spoken}.`}
          >
            <defs>
              {KINDS.map(({ kind }) => (
                <marker
                  key={kind}
                  id={`arrow-${kind}`}
                  className={`arrow ${kind}`}
                  viewBox="0 0 8 8"
                  refX="5"
                  refY="4"
                  markerWidth="9"
                  markerHeight="9"
                  markerUnits="userSpaceOnUse"
                  orient="auto"
                >
                  <path d="M0 0 L8 4 L0 8 z" />
                </marker>
              ))}
            </defs>
            <g className="wall">
              <rect x={layout.wall.x} y={layout.wall.y} width={layout.wall.w} height={layout.wall.h} rx={4} />
              <rect className="cap" x={layout.wall.x} y={layout.wall.y} width={layout.wall.w} height={narrow ? 26 : 25} rx={4} />
              <text x={layout.wall.x + layout.wall.w / 2} y={narrow ? 18 : 20}>
                {narrow ? "Gate" : "Gateway"}
              </text>
            </g>
            {withLabels(earlier).map(({ flow, label }) => (
              <Wire key={`old-${flow.id}`} flow={flow} label={label} layout={layout} faded />
            ))}
            {withLabels(current).map(({ flow, label }) => (
              <Wire key={flow.id} flow={flow} label={label} layout={layout} faded={!live} />
            ))}
            {names.map((id) => (
              <Device key={id} id={id} lab={lab} layout={layout} />
            ))}
          </svg>
          <p className="caption">
            {caption}
            {live && unusual.length === 0 && earlier.length > 0 && earlierAt && `, from ${clockTime(earlierAt)}.`}
          </p>
          {failed3d && <p className="caption">3D could not start on this device, so this is the 2D map.</p>}
        </>
      )}
    </section>
  );
}
