"use client";

import { useEffect, useState } from "react";
import { isRunning } from "@/lib/demo";
import { tellStory } from "@/lib/story";
import { useDemo } from "@/lib/useDemo";
import { useLab } from "@/lib/useLab";
import { useHomeView, useWide } from "@/lib/useHomeView";
import { useNow } from "@/lib/useNow";
import { ALL_BOARDS } from "@/lib/boards/kinds";
import { useBoards } from "@/lib/boards/useBoards";
import { doorRequests } from "@/lib/boards/words";
import { clockTime } from "@/lib/describe";
import { AttackPanel } from "./AttackPanel";
import { AuditLog } from "./AuditLog";
import { Decisions } from "./Decisions";
import { DevicesTab } from "./DevicesTab";
import { EventDialog } from "./EventDialog";
import { GatewayLog } from "./GatewayLog";
import { HardwareTab } from "./HardwareTab";
import { HomeMap } from "./HomeMap";
import { InvestigationTab, ScoreTab } from "./IncidentTabs";
import { LivePanel } from "./LivePanel";
import { LockCard } from "./LockCard";
import { ScorePanel } from "./ScorePanel";
import { Tabs } from "./Tabs";
import { Timeline } from "./Timeline";
import { Transcript } from "./Transcript";
import { WordGuide } from "./WordGuide";

const SLOW_START_MS = 5000;
/** After this long without an answer, the page no longer calls itself live. */
const OLD_AFTER_MS = 9000;

function Waiting({ since, now, problem, onRetry }: { since: number; now: number; problem: string | null; onRetry: () => void }) {
  const seconds = Math.max(0, Math.round((now - since) / 1000));
  const slow = now - since > SLOW_START_MS;
  return (
    <div className="waiting">
      <div role="status">
        <h2>{problem ? "Cannot start the lab yet" : slow ? "SENTINEL server is waking up. This may take a moment." : "Setting up your lab"}</h2>
        {problem ? (
          <p>{problem} The page tries again by itself.</p>
        ) : (
          slow && <p>The free server sleeps when nobody uses it. Waking it can take about a minute.</p>
        )}
      </div>
      {slow && <p className="muted">Waiting for {seconds} seconds.</p>}
      {problem && (
        <button type="button" className="primary" onClick={onRetry}>
          Try again now
        </button>
      )}
    </div>
  );
}

export function Lab() {
  const tools = useLab();
  const { lab, arrivals, answeredAt, problem, notice, busy, retry, readEvent, readAudit } = tools;
  const { demo, clock, start, resume, stop, resetAll } = useDemo(tools);
  const [openEvent, setOpenEvent] = useState<number | null>(null);
  const now = useNow();
  const [boardsOn, setBoardsOn] = useState(true);
  const [hardwareShown, setHardwareShown] = useState(false);
  const wide = useWide();
  const homeView = useHomeView();
  // On a wide screen the lock has its place from the start. On a small one it joins when
  // a demo starts or somebody tries the door.
  const lockShown = boardsOn && lab !== null && (wide || demo.phase !== "idle" || doorRequests(lab).any);
  const view = useBoards(lab, !boardsOn ? [] : hardwareShown ? ALL_BOARDS : lockShown ? ["lock"] : []);
  const [since] = useState(() => Date.now());
  // The header is outside this component, so it reads the mode from the page itself.
  const isLive = lab?.live !== undefined;
  useEffect(() => {
    if (!isLive) return;
    document.documentElement.dataset.mode = "live";
    return () => {
      delete document.documentElement.dataset.mode;
    };
  }, [isLive]);
  // The 3D home still tells the simulated story, so live mode starts with the 2D map.
  const [mapChosen, setMapChosen] = useState(false);
  const mapView = isLive && !mapChosen ? "2d" : homeView.view;

  if (!lab || answeredAt === null) return <Waiting since={since} now={now} problem={problem} onRetry={retry} />;

  const late = now - answeredAt > OLD_AFTER_MS;
  const live = !problem && !late;
  const story = tellStory(lab);
  const { home } = lab;

  return (
    <>
      <div className={`dash ${lockShown ? "with-lock" : ""} ${mapView === "3d" ? "show-3d" : ""}`}>
        <div className={`story ${live ? story.tone : "old"}`}>
          <p className="say" aria-live="polite">
            <span>{story.happened}</span> <span>{story.did}</span>
          </p>
          <p className="detected">{story.detected}</p>
          <div className="link-state" role="status">
            {/* The page's own banner is not part of the full screen view. */}
            <span className="only-full">
              {isLive ? "Live: real network traffic. Lock and bulb are software devices." : "Controlled simulation. No real devices."}
            </span>
            {live ? (
              <span className="on">Connected, live</span>
            ) : (
              <>
                <span className="off">
                  {problem ? "Connection lost." : "SENTINEL server is slow or waking up. This may take a moment."} Not live:
                  shown as of {clockTime(new Date(answeredAt).toISOString())}.
                </span>
                <button type="button" onClick={retry}>
                  Try again now
                </button>
              </>
            )}
            <WordGuide />
          </div>
          {notice && (
            <p className="notice" role="alert">
              {notice}
            </p>
          )}
        </div>
        <HomeMap
          lab={lab}
          arrivals={arrivals}
          now={now}
          live={live}
          tight={false}
          demo={demo}
          view={mapView}
          failed3d={homeView.failed}
          onView={(next) => {
            setMapChosen(true);
            homeView.choose(next);
          }}
          onFail3d={homeView.fail}
        />
        <div className="side">
          {lockShown && <LockCard lab={lab} view={view} />}
          {lab.live ? (
            <LivePanel lab={lab} live={lab.live} busy={busy} blocked={problem !== null} onReset={resetAll} onCamera={tools.camera} />
          ) : (
          <AttackPanel
            lab={lab}
            demo={demo}
            busy={busy}
            blocked={problem !== null}
            onStep={tools.attack}
            onScenario={tools.scenario}
            onDemo={start}
            onContinue={resume}
            onStop={stop}
            onReset={resetAll}
          />
          )}
        </div>
        <ScorePanel lab={lab} />
        <Decisions lab={lab} demo={demo} clock={clock} busy={busy} blocked={problem !== null} now={now} onDecide={tools.decide} />
      </div>

      <Tabs
        tabs={[
          {
            id: "investigation",
            label: "Investigation",
            content: () => (
              <InvestigationTab
                lab={lab}
                busy={busy}
                onDecide={tools.decide}
                onInvestigate={tools.investigate}
                onEvent={setOpenEvent}
              />
            ),
          },
          { id: "score", label: "Score", content: () => <ScoreTab lab={lab} onEvent={setOpenEvent} /> },
          {
            id: "timeline",
            label: "Timeline",
            content: () => (
              <>
                <Timeline lab={lab} onEvent={setOpenEvent} />
                <Transcript attacker={lab.attacker} home={home} onEvent={setOpenEvent} />
              </>
            ),
          },
          {
            id: "devices",
            label: "Device Problems",
            content: () => (
              <DevicesTab lab={lab} busy={busy} onScan={tools.scan} onConnect={tools.connect} onEvent={setOpenEvent} />
            ),
          },
          {
            id: "hardware",
            label: "Hardware",
            content: () => (
              <HardwareTab
                lab={lab}
                view={view}
                on={boardsOn}
                off={busy !== null || isRunning(demo) || problem !== null}
                onSwitch={setBoardsOn}
                onShown={setHardwareShown}
                onDoor={() => tools.scenario("door")}
                onEvent={setOpenEvent}
              />
            ),
          },
          {
            id: "audit",
            label: "Audit Log",
            content: () => <AuditLog lab={lab} readAudit={readAudit} onEvent={setOpenEvent} />,
          },
          {
            id: "gateway",
            label: "Gateway Log",
            content: () => (
              <GatewayLog events={lab.events} home={home} incidents={lab.incidents} onEvent={setOpenEvent} />
            ),
          },
        ]}
      />
      <p className="muted lab-end">
        {isLive ? (
          "This dashboard opens on this Mac only. Records are deleted when SENTINEL stops."
        ) : (
          <>
            This lab is yours alone. It ends at{" "}
            {new Date(lab.expires_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })} if left idle.
          </>
        )}
      </p>
      <EventDialog seq={openEvent} home={home} readEvent={readEvent} onClose={() => setOpenEvent(null)} />
    </>
  );
}
