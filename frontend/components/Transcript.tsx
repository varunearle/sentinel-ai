import type { Attacker, HomeDevice } from "@/lib/api";
import { STEPS } from "@/lib/demo";
import { clockTime, withNames } from "@/lib/describe";
import { EventLinks } from "./EventLinks";

type Props = { attacker: Attacker; home: HomeDevice[]; onEvent: (seq: number) => void };

export function Transcript({ attacker, home, onEvent }: Props) {
  if (attacker.log.length === 0) return null;
  return (
    <>
      <h3 className="gap">What the attacker saw</h3>
      <p className="muted">Only what devices answered. The attacker cannot tell the fake camera from the real one.</p>
      <ol className="transcript" tabIndex={0} aria-label="What the attacker saw, newest first">
        {[...attacker.log].reverse().map((entry) => (
          <li key={`${entry.ts}-${entry.step}`}>
            <h4>
              {STEPS.find((s) => s.id === entry.step)?.label} <span className="muted">{clockTime(entry.ts)}</span>
            </h4>
            {entry.lines.map((line, i) => (
              <div key={line.event ?? `line-${i}`} className="line">
                <pre>{withNames(line.text.trim(), home)}</pre>
                {line.event !== null && <EventLinks events={[line.event]} onEvent={onEvent} />}
              </div>
            ))}
          </li>
        ))}
      </ol>
    </>
  );
}
