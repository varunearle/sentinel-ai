"use client";

import { useEffect, useRef, useState } from "react";
import type { LabState } from "@/lib/api";
import type { DemoState } from "@/lib/demo";
import { labelOf } from "@/lib/describe";
import { demoPlace, doorOpening, itemsOf, newestRoute, sceneState, type Route } from "@/lib/home3d/input";
import { initScene, type Options, type Scene, type View } from "@/lib/home3d/scene";
import type { Arrival } from "@/lib/useLab";

// The 3D home, designed by Anudeep GRS. It shows the lab and changes nothing in it.

type Props = { lab: LabState; arrivals: Arrival[]; now: number; live: boolean; demo: DemoState; onFail: () => void };

const VIEWS: [View, string][] = [
  ["house", "House"],
  ["camera", "Home camera"],
  ["decoy_camera", "Decoy"],
  ["compare", "Compare"],
];
const PLACES: [string, string][] = [
  ["home", "Whole house"],
  ["living", "Living room"],
  ["kitchen", "Kitchen"],
  ["bedroom", "Bedroom"],
  ["entry", "Entrance"],
  ["yard", "Front yard"],
];
const PANEL_INK = "#a3eaff";

function drawPanel(canvas: HTMLCanvasElement, [mode, detail]: [string, string]) {
  const pen = canvas.getContext("2d");
  if (!pen) return;
  pen.fillStyle = "#000";
  pen.fillRect(0, 0, 128, 64);
  pen.fillStyle = PANEL_INK;
  pen.font = "10px monospace";
  pen.fillText("SENTINEL", 4, 12);
  pen.fillText(detail, 4, 58);
  pen.font = "bold 24px monospace";
  pen.fillText(mode, 4, 40);
}

function routeInWords({ event, from, to, kind }: Route, lab: LabState): string {
  const name = (key: string) => {
    const device = lab.home.find((d) => d.key === key);
    return device ? labelOf(device) : key === "internet" ? "the internet" : "Gateway";
  };
  const end = {
    normal: "",
    suspicious: ", suspicious",
    diverted: ", diverted by the gateway",
    blocked: ", stopped at the gateway",
  }[kind];
  return `${name(from)} to ${name(to)}${end} (event ${event})`;
}

export default function Home3D({ lab, arrivals, now, live, demo, onFail }: Props) {
  const holder = useRef<HTMLDivElement>(null);
  const box = useRef<HTMLDivElement>(null);
  const scene = useRef<Scene | null>(null);
  const panel = useRef<HTMLCanvasElement | null>(null);
  const [view, setView] = useState<View>("house");
  const [place, setPlace] = useState("home");
  const [selected, setSelected] = useState("");
  const [night, setNight] = useState(false);
  const [roof, setRoof] = useState(false);
  const [quick, setQuick] = useState(() => matchMedia("(prefers-reduced-motion: reduce)").matches);
  const [tall, setTall] = useState(false);

  const state = sceneState(lab);
  const door = doorOpening(lab, arrivals);
  const items = itemsOf(lab, door !== null && now < door.until);
  const route = newestRoute(lab, arrivals, now);
  const chosen = items.find((i) => i.key === selected);

  const show = (next: View) => {
    setView(next);
    scene.current?.view(next);
  };
  const go = (key: string) => {
    if (key !== "home") setRoof(false);
    show("house");
    setPlace(PLACES.some(([id]) => id === key) ? key : "");
    scene.current?.go(key);
  };
  const pick = (key: string) => {
    setSelected(key);
    scene.current?.select(key);
    if (key === "camera" || key === "decoy_camera") show(key);
    else if (state.online[key] !== false) go(key);
  };
  const latest = useRef({ pick, onFail });
  latest.current = { pick, onFail };

  useEffect(() => {
    const canvas = document.createElement("canvas");
    canvas.width = 128;
    canvas.height = 64;
    panel.current = canvas;
    try {
      scene.current = initScene(
        box.current!,
        canvas,
        (key) => latest.current.pick(key),
        () => latest.current.onFail(),
      );
    } catch {
      latest.current.onFail();
      return;
    }
    // The same rule the scene uses to put the two cameras above each other.
    const size = new ResizeObserver(([{ contentRect }]) => setTall(contentRect.width < contentRect.height * 1.22));
    size.observe(box.current!);
    const motion = matchMedia("(prefers-reduced-motion: reduce)");
    const update = () => setQuick(motion.matches);
    motion.addEventListener("change", update);
    return () => {
      motion.removeEventListener("change", update);
      size.disconnect();
      scene.current?.dispose();
      scene.current = null;
    };
  }, []);

  useEffect(() => {
    const options: Options = { quick, night, roof, showNet: true, quality: "auto" };
    scene.current?.options(options);
  }, [quick, night, roof]);

  // The lab is new every two seconds. The house changes only when something in it did.
  const stateKey = JSON.stringify(state);
  useEffect(() => {
    if (panel.current) drawPanel(panel.current, state.panel);
    scene.current?.sync(state);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [stateKey]);

  const routeKey = route ? `${route.event} ${route.kind} ${route.stops.join()}` : "";
  useEffect(() => {
    scene.current?.traffic(route);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [routeKey]);

  const doorEvent = door?.event;
  useEffect(() => {
    const left = door ? door.until - Date.now() : 0;
    if (left > 0) scene.current?.openDoor(left);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [doorEvent]);

  // The demo leads the camera, unless the visitor is looking through a home camera.
  const lead = demoPlace(demo);
  useEffect(() => {
    if (lead && view === "house") go(lead);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lead]);

  const feeds = view === "compare" ? (["camera", "decoy_camera"] as const) : view === "house" ? [] : [view];
  const offerCompare = state.mode === "DIVERT" && view !== "compare";

  return (
    <div className="home3d" ref={holder}>
      <div className="home3d-bar">
        <div role="group" aria-label="Views">
          {VIEWS.map(([id, label]) => (
            <button key={id} type="button" aria-pressed={view === id} onClick={() => show(id)}>
              {label}
            </button>
          ))}
        </div>
        <div>
          <select aria-label="Go to a room" value={place} onChange={(e) => go(e.target.value)}>
            {place === "" && <option value="">Close-up</option>}
            {PLACES.map(([id, label]) => (
              <option key={id} value={id}>
                {label}
              </option>
            ))}
          </select>
          <button type="button" aria-pressed={night} onClick={() => setNight(!night)}>
            Night
          </button>
          <button type="button" aria-pressed={roof} onClick={() => setRoof(!roof)}>
            Roof
          </button>
          {document.fullscreenEnabled && (
            <button
              type="button"
              onClick={() => void (document.fullscreenElement ? document.exitFullscreen() : holder.current?.requestFullscreen())}
            >
              Full screen
            </button>
          )}
        </div>
      </div>
      <div className="home3d-main">
        <div className="home3d-scene">
          <div className="home3d-canvas" ref={box} />
          {feeds.length > 0 && (
            <div className={`feed-names ${tall ? "tall" : ""}`}>
              {feeds.map((id) => (
                <div key={id}>
                  <span>
                    {id === "camera" ? "Home camera" : "Decoy camera"}, {state.online[id] ? "simulated view" : "not connected (simulated)"}
                  </span>
                </div>
              ))}
            </div>
          )}
          {offerCompare && (
            <button type="button" className="offer" onClick={() => show("compare")}>
              Compare both cameras
            </button>
          )}
        </div>
        <ul className="home3d-list" aria-label="Devices in the 3D home">
          {items.map(({ key, name, state: words }) => (
            <li key={key}>
              <button type="button" aria-pressed={key === selected} onClick={() => pick(key)}>
                <span>{name}</span> <small>{words}</small>
              </button>
            </li>
          ))}
        </ul>
      </div>
      <p className="caption">
        {!live
          ? "Not live. This is the last state the server sent."
          : view === "compare"
            ? "A guest visit switches the lamp. Only the home camera shows it."
            : route
              ? `Live: ${routeInWords(route, lab)}.`
              : "Idle: no request at this moment."}
        {chosen && <strong> {`${chosen.name}: ${chosen.state}.`}</strong>}
      </p>
    </div>
  );
}
