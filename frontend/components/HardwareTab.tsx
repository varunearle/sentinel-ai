import { useEffect, type ReactNode } from "react";
import type { LabState } from "@/lib/api";
import { fits, type BoardItem } from "@/lib/boards/queue";
import type { DeviceBoard } from "@/lib/boards/kinds";
import type { BoardsView } from "@/lib/boards/useBoards";
import { boardState, lockInWords, ownerResult } from "@/lib/boards/words";
import { howItEnded, nameOf } from "@/lib/describe";
import { LightParts, LockParts, PanelParts } from "./BoardParts";

const ROWS = 12;
const BOARD_NAME: Record<DeviceBoard, string> = {
  lock: "Smart lock",
  bulb: "Smart bulb",
  camera: "Home camera (simulated)",
  decoy_camera: "Fake camera (decoy)",
};

type Props = {
  lab: LabState;
  view: BoardsView;
  on: boolean;
  off: boolean;
  onSwitch: (on: boolean) => void;
  onShown: (shown: boolean) => void;
  onDoor: () => void;
  onEvent: (seq: number) => void;
};

function BoardCard({ title, says, small, children }: { title: string; says: string; small?: boolean; children: ReactNode }) {
  return (
    <section className={small ? "board small" : "board"}>
      <h3>
        {title} <span className="virtual">Virtual hardware</span>
      </h3>
      {children}
      <p className="board-says">{says}</p>
    </section>
  );
}

export function HardwareTab({ lab, view, on, off, onSwitch, onShown, onDoor, onEvent }: Props) {
  useEffect(() => {
    onShown(true);
    return () => onShown(false);
  }, [onShown]);

  const reached = lab.boards?.reached;
  const says = (id: DeviceBoard | "panel", text: string) => {
    if (!lab.boards) return "The server sends nothing for the boards.";
    const state = boardState(id, view);
    return state === "running" ? text : state === "failed" ? "This board could not start. SENTINEL works without it." : "The board is starting.";
  };
  const times = (n = 0) => `${n} ${n === 1 ? "time" : "times"}`;
  const lit = view.parts.panel?.lit ?? {};
  const mode = lit.red ? "BLOCK" : lit.amber ? "DIVERT" : "WATCH";
  const door = ownerResult(lab);
  const items = (lab.boards?.items ?? []).filter((i) => i.command !== "STATUS").slice(-ROWS).reverse();

  return (
    <>
      <div className="bar">
        <p>
          <strong className="virtual">Virtual hardware.</strong> These boards are simulated. Each one runs compiled Arduino
          firmware on a simulated ATmega328P chip in your browser. They sit behind the gateway and only hear about requests it
          delivered. They cannot change a score, a block or an approval.
        </p>
        <button type="button" aria-pressed={!on} onClick={() => onSwitch(!on)}>
          {on ? "Switch the boards off" : "Switch the boards on"}
        </button>
      </div>
      {!lab.live && <div className="door">
        <button type="button" className="primary big" disabled={off} onClick={onDoor}>
          Owner opens the door
        </button>
        <p role="status">
          {door ? (
            <>
              {door.text}{" "}
              <button type="button" className="link" onClick={() => onEvent(door.event)}>
                Event {door.event}
              </button>
            </>
          ) : (
            "Sends the owner's own request from the simulated phone, through the gateway."
          )}
        </p>
      </div>}

      {on ? (
        <div className="boards">
          <BoardCard title="Smart lock" says={lockInWords(lab, view)}>
            <LockParts parts={view.parts.lock} />
          </BoardCard>
          <BoardCard title="Gateway panel" says={says("panel", `The gateway is in ${mode} mode.`)}>
            <PanelParts parts={view.parts.panel} />
          </BoardCard>
          <BoardCard small title="Smart bulb" says={says("bulb", `${view.parts.bulb?.lit.lamp ? "On" : "Off"}. Switched ${times(reached?.bulb)}.`)}>
            <LightParts parts={view.parts.bulb} name="lamp" color="yellow" label="Lamp" />
          </BoardCard>
          <BoardCard small title="Home camera (simulated)" says={says("camera", `Answered ${times(reached?.camera)}. Blinks when it answers.`)}>
            <LightParts parts={view.parts.camera} name="light" color="green" label="Real" />
          </BoardCard>
          <BoardCard small title="Fake camera (decoy)" says={says("decoy_camera", `Answered ${times(reached?.decoy_camera)}. Lights when it answers.`)}>
            <LightParts parts={view.parts.decoy_camera} name="light" color="blue" label="Fake" />
          </BoardCard>
        </div>
      ) : (
        <p className="empty">The boards are switched off. Detection, scores, blocking and approvals work the same without them.</p>
      )}

      <h3 className="gap">What reached the boards</h3>
      <p className="muted">
        The gateway&apos;s record is what counts. What a board says is shown beside it and is not sent to the server. Blocked
        requests are missing here because they never reach a board.
      </p>
      {items.length === 0 ? (
        <p className="empty">No request has asked a board to do anything yet.</p>
      ) : (
        <div className="table">
          <table className="wrap">
            <thead>
              <tr>
                <th>Event</th>
                <th>Board</th>
                <th>Sent by</th>
                <th>Gateway&apos;s record</th>
                <th>Board says (not trusted)</th>
              </tr>
            </thead>
            <tbody>
              {items.map((item) => (
                <Row key={item.event} item={item} lab={lab} view={view} onEvent={onEvent} />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

function Row({ item, lab, view, onEvent }: { item: BoardItem; lab: LabState; view: BoardsView; onEvent: (seq: number) => void }) {
  const event = lab.events.find((e) => e.seq === item.event);
  const report = view.reports.findLast((r) => r.board === item.board && r.event === item.event);
  const agrees = report ? fits(item, report, event) : null;
  return (
    <tr>
      <td>
        <button type="button" className="link" onClick={() => onEvent(item.event)}>
          {item.event}
        </button>
      </td>
      <td>{BOARD_NAME[item.board]}</td>
      <td>{!event ? "See the event" : event.origin === "home" ? nameOf(event.src_ip, lab.home) : "SENTINEL's own check"}</td>
      <td>{event ? howItEnded(event) : "See the event"}</td>
      <td className={agrees === false ? "decision block" : undefined}>
        {report ? `${report.said}${agrees === false ? ", which does not fit the gateway's record" : ""}` : "Not running then"}
      </td>
    </tr>
  );
}
