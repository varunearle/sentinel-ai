import type { LabState } from "@/lib/api";
import { doorRequests, lockInWords } from "@/lib/boards/words";
import type { BoardsView } from "@/lib/boards/useBoards";
import { LockParts } from "./BoardParts";

/** The virtual lock on the first screen. The words come from the gateway's record, the drawing from the board. */
export function LockCard({ lab, view }: { lab: LabState; view: BoardsView }) {
  const { reached, stopped } = doorRequests(lab);
  return (
    <section className="lock-card" aria-labelledby="lock-title">
      <h2 id="lock-title">Smart lock</h2>
      <p className="virtual">Virtual hardware</p>
      <LockParts parts={view.parts.lock} />
      <p className="board-says">{lockInWords(lab, view)}</p>
      <dl className="door-count">
        <div>
          <dt>Reached the lock</dt>
          <dd>{reached}</dd>
        </div>
        <div>
          <dt>Stopped by the gateway</dt>
          <dd>{stopped}</dd>
        </div>
      </dl>
    </section>
  );
}
