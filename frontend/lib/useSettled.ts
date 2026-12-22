"use client";

import { useEffect, useState } from "react";

/** Long enough to notice that a list has moved, too short to be in the way. */
export const SETTLE_MS = 800;

/**
 * False for a moment after `shape` changes. Decision buttons can move when another device needs
 * an answer, and a click that was already on its way must not land on a different device.
 */
export function useSettled(shape: string): boolean {
  const [seen, setSeen] = useState(shape);
  useEffect(() => {
    const timer = setTimeout(() => setSeen(shape), SETTLE_MS);
    return () => clearTimeout(timer);
  }, [shape]);
  return seen === shape;
}
