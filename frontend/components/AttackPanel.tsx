import type { AttackStep, LabState, Scenario } from "@/lib/api";
import { resultOf } from "@/lib/attackResult";
import { isRunning, STEPS, type DemoState } from "@/lib/demo";

const NEEDS: Record<AttackStep, string> = {
  scan: "",
  password: "Scan first to find targets.",
  files: "Get into a camera first.",
  token: "Find a key in the camera files first.",
};

type Props = {
  lab: LabState;
  demo: DemoState;
  busy: string | null;
  blocked: boolean;
  onStep: (step: AttackStep) => void;
  onScenario: (name: Scenario) => void;
  onDemo: () => void;
  onContinue: () => void;
  onStop: () => void;
  onReset: () => void;
};

export function AttackPanel(props: Props) {
  const { lab, demo, busy, blocked, onStep, onScenario, onDemo, onContinue, onStop, onReset } = props;
  const running = isRunning(demo);
  const off = busy !== null || running || blocked;
  const canContinue = (demo.phase === "stopped" || demo.phase === "failed") && demo.step > 0;

  return (
    <section className="attack" aria-labelledby="attack-title">
      <h2 id="attack-title">Attack controls</h2>
      <div className="demo">
        {running ? (
          <button type="button" className="primary big" onClick={onStop}>
            Stop the demo
          </button>
        ) : (
          <button type="button" className="primary big" onClick={onDemo} disabled={busy !== null || blocked}>
            Run guided demo
          </button>
        )}
        <button type="button" className="big" onClick={onReset} disabled={busy === "reset" || blocked}>
          {busy === "reset" ? "Resetting" : "Reset"}
        </button>
      </div>
      <p className={`demo-message ${demo.phase}`} role="status">
        {demo.message || "Runs the four steps below, then the attacker tries again. It starts with a clean home."}{" "}
        {canContinue && (
          <button type="button" className="text" onClick={onContinue} disabled={busy !== null || blocked}>
            {demo.step < STEPS.length ? `Continue from step ${demo.step + 1}` : "Try the last check again"}
          </button>
        )}
      </p>

      <ol className="steps">
        {STEPS.map((step, i) => {
          const active = busy === step.id || (demo.phase === "running" && demo.step === i);
          const result = resultOf(step.id, lab);
          const ready = lab.attacker.ready[step.id];
          return (
            <li key={step.id}>
              <button
                type="button"
                className={`step ${active ? "active" : result ? "done" : ""}`}
                disabled={off || !ready}
                aria-current={active ? "step" : undefined}
                onClick={() => onStep(step.id)}
              >
                <span className="no">{i + 1}</span>
                <span>
                  <strong>{step.label}</strong>
                  <span className="result">
                    {active ? "Waiting for the server" : (result ? `Done: ${result}` : (ready ? step.short : NEEDS[step.id]))}
                  </span>
                </span>
              </button>
            </li>
          );
        })}
      </ol>

      <h3 className="tests-title">Other tests</h3>
      <div className="tests">
        <button type="button" disabled={off} onClick={() => onScenario("door")}>
          Owner opens the door
        </button>
        <button type="button" disabled={off} onClick={() => onScenario("guest")}>
          Guest visit
        </button>
        <button type="button" disabled={off} onClick={() => onScenario("phone")}>
          Infected owner&apos;s phone
        </button>
        <button type="button" disabled={off} onClick={() => onScenario("outbound")}>
          Speaker calls unknown server
        </button>
      </div>
    </section>
  );
}
