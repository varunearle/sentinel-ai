import { useCallback, useEffect, useState } from "react";

export type HomeView = "2d" | "3d";
export const VIEW_KEY = "sentinel-view";

/** Below this width the page has one or two columns and the 2D map comes first. */
export const WIDE_SCREEN = "(min-width: 1101px)";

function remembered(): HomeView | null {
  try {
    const view = localStorage.getItem(VIEW_KEY);
    return view === "2d" || view === "3d" ? view : null;
  } catch {
    return null;
  }
}

/** Whether this computer draws 3D with a graphics card. Without one the house would be slow. */
function draws3d(): boolean {
  try {
    const gl = document.createElement("canvas").getContext("webgl2", { failIfMajorPerformanceCaveat: true });
    gl?.getExtension("WEBGL_lose_context")?.loseContext();
    return gl !== null;
  } catch {
    return false;
  }
}

export function useWide(): boolean {
  const [wide, setWide] = useState(false);
  useEffect(() => {
    const query = matchMedia(WIDE_SCREEN);
    const update = () => setWide(query.matches);
    update();
    query.addEventListener("change", update);
    return () => query.removeEventListener("change", update);
  }, []);
  return wide;
}

/** 3D first on a computer that can draw it, the 2D map everywhere else. The visitor's own choice wins. */
export function useHomeView() {
  const [view, setView] = useState<HomeView>("2d");
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    setView(remembered() ?? (matchMedia(WIDE_SCREEN).matches && draws3d() ? "3d" : "2d"));
  }, []);
  const choose = useCallback((next: HomeView) => {
    setView(next);
    setFailed(false);
    try {
      localStorage.setItem(VIEW_KEY, next);
    } catch {
      // Storage is blocked. The choice lasts until the page is opened again.
    }
  }, []);
  const fail = useCallback(() => {
    setView("2d");
    setFailed(true);
  }, []);
  return { view, failed, choose, fail };
}
