"use client";

import { createElement, useEffect, useState } from "react";
import type { Parts } from "@/lib/boards/board";

// The drawings come from @wokwi/elements and are loaded in the browser only.
// They show the pins of the simulated chip. Next to them is always the same in words.

let drawings: Promise<unknown> | null = null;
function useDrawings(): boolean {
  const [ready, setReady] = useState(false);
  useEffect(() => {
    let gone = false;
    drawings ??= import("@/lib/boards/drawings");
    drawings.then(
      () => !gone && setReady(true),
      () => (drawings = null),
    );
    return () => {
      gone = true;
    };
  }, []);
  return ready;
}

const Led = ({ color, on, label }: { color: string; on: boolean; label: string }) => (
  <figure className="led">
    {createElement("wokwi-led", { color, value: on, brightness: 1 })}
    <figcaption>{label}</figcaption>
  </figure>
);

const Lcd = ({ lines }: { lines: [string, string] }) => (
  <div className="lcd">{createElement("wokwi-lcd1602", { text: lines.join(""), background: "green" })}</div>
);

const OFF: Parts = { servo: 0, lit: {}, sound: false, lcd: [" ".repeat(16), " ".repeat(16)] };

export function LockParts({ parts = OFF }: { parts?: Parts }) {
  if (!useDrawings()) return <div className="parts lock-parts" />;
  return (
    <div className="parts lock-parts" aria-hidden="true">
      <div className="servo">{createElement("wokwi-servo", { angle: parts.servo ?? 0, hornColor: "#fff" })}</div>
      <Led color="green" on={!!parts.lit.green} label="Open" />
      <Led color="red" on={!!parts.lit.red} label="Refused" />
      <Lcd lines={parts.lcd} />
    </div>
  );
}

export function PanelParts({ parts = OFF }: { parts?: Parts }) {
  if (!useDrawings()) return <div className="parts panel-parts" />;
  return (
    <div className="parts panel-parts" aria-hidden="true">
      <Lcd lines={parts.lcd} />
      <Led color="green" on={!!parts.lit.green} label="Watch" />
      <Led color="orange" on={!!parts.lit.amber} label="Divert" />
      <Led color="red" on={!!parts.lit.red} label="Block" />
    </div>
  );
}

export function LightParts({ parts = OFF, name, color, label }: { parts?: Parts; name: string; color: string; label: string }) {
  if (!useDrawings()) return <div className="parts one-light" />;
  return (
    <div className="parts one-light" aria-hidden="true">
      <Led color={color} on={!!parts.lit[name]} label={label} />
    </div>
  );
}
