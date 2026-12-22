import type { Metadata } from "next";
import { HarderCases, RecordedTraffic } from "@/components/Accuracy";
import latest from "@/evidence/latest.json";
import { EARLIER, metricsOf, NOT_MEASURED, readReport, UNMEASURED } from "@/lib/results";

export const metadata: Metadata = { title: "Results | SENTINEL AI" };

const inIndia = (iso: string) =>
  `${new Date(iso).toLocaleString("en-GB", { timeZone: "Asia/Kolkata", dateStyle: "long", timeStyle: "medium" })} IST`;

const yesNo = (value: boolean | undefined) => (value === undefined ? "Not recorded" : value ? "Yes" : "No");

export default function Results() {
  const report = readReport(latest);
  const folder = report ? `/evidence/${report.run_id}` : null;
  const failed = report?.runs.filter((r) => !r.completed).length ?? 0;
  const KIND = { attack: "Attack", guest: "Guest visit", phone: "Infected owner's phone" };

  return (
    <div className="results">
      <h1>Measured results</h1>
      <p>
        <span className="label">Controlled simulation</span>
      </p>
      <p>
        This page has three separate tests: the attack of the demo, harder cases in the same simulated home, and recorded
        traffic from a research dataset. They are never added together.
      </p>
      <p>
        The first numbers come from recorded runs of the same simulated home you can use on the dashboard. They show that the
        defence does what it was built to do in known scenarios. They do not show how it would do in a real home.
      </p>

      <section aria-labelledby="numbers">
        <h2 id="numbers">The attack of the demo</h2>
        <p className="muted">{report
            ? `Measured ${inIndia(report.started_at)}. ${report.runs.length} runs started, ${failed} failed.${failed > 0 ? " Failed runs are not in the results below." : ""}`
            : NOT_MEASURED}</p>
        <div className="table" tabIndex={0} role="region" aria-label="Measured results table">
          <table className="measures">
            <thead>
              <tr>
                <th scope="col">Measure</th>
                <th scope="col">Result</th>
                <th scope="col">Completed runs</th>
                <th scope="col">What was measured</th>
              </tr>
            </thead>
            <tbody>
              {metricsOf(report).map((m) => (
                <tr key={m.name}>
                  <th scope="row">{m.name}</th>
                  <td className="num">{m.value ?? NOT_MEASURED}</td>
                  <td>
                    <span className="on-phone">Completed runs: </span>
                    {m.runs}
                  </td>
                  <td>
                    {m.meaning} {folder && m.value && <a href={`${folder}/output.txt`}>Recorded output</a>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <HarderCases />
      <RecordedTraffic />

      <section aria-labelledby="missing">
        <h2 id="missing">What we have not measured</h2>
        <div className="table" tabIndex={0} role="region" aria-label="Not measured table">
          <table>
            <tbody>
              {UNMEASURED.map((m) => (
                <tr key={m.name}>
                  <th scope="row">{m.name}</th>
                  <td>{NOT_MEASURED}</td>
                  <td>{m.why}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {report && folder && (
        <>
          <section aria-labelledby="repeat">
            <h2 id="repeat">Check it yourself</h2>
            <p>
              The script uses only the public API, like the dashboard does. It starts {report.labs_at_once} labs at once and
              deletes them afterwards.
            </p>
            <pre tabIndex={0} aria-label="Command">{`cd backend\npip install -r requirements-dev.txt\n${report.command}`}</pre>
            <ul>
              <li>
                <a href={`${folder}/benchmark.py.txt`}>The script that made these results</a>
              </li>
              <li>
                <a href={`${folder}/output.txt`}>Its output, one line per run</a>
              </li>
              <li>
                <a href={`${folder}/results.json`}>The recorded data this page is calculated from</a>
              </li>
            </ul>
            <dl>
              <dt>Run identifier</dt>
              <dd>{report.run_id}</dd>
              <dt>Started</dt>
              <dd>{inIndia(report.started_at)}</dd>
              <dt>Finished</dt>
              <dd>{inIndia(report.finished_at)}</dd>
              <dt>Runs</dt>
              <dd>
                {report.runs.length} started, {failed} failed
              </dd>
              <dt>Measured server</dt>
              <dd>
                {report.target}, version {report.server_version}
              </dd>
              <dt>Measured from</dt>
              <dd>{report.client}</dd>
              <dt>How time was measured</dt>
              <dd>
                {report.runs.some((r) => r.clock === "perf_counter_ns")
                  ? "Python time.perf_counter_ns, start and end in the same server process. Slow runs are kept."
                  : "An older method, so this page shows no times."}
              </dd>
              <dt>Script checksum</dt>
              <dd>SHA-256 {report.script_sha256}</dd>
            </dl>
            {EARLIER.filter((e) => e.run_id !== report.run_id).map((e) => (
              <p className="muted" key={e.run_id}>
                An earlier benchmark, <a href={`/evidence/${e.run_id}/output.txt`}>{e.run_id}</a>, is kept as a record. {e.why}
              </p>
            ))}
          </section>

          <section aria-labelledby="runs">
            <h2 id="runs">Every run</h2>
            <div className="table" tabIndex={0} role="region" aria-label="All runs table">
              <table>
                <thead>
                  <tr>
                    <th scope="col">Run</th>
                    <th scope="col">Scenario</th>
                    <th scope="col">Completed</th>
                    <th scope="col">Score</th>
                    <th scope="col">Alert raised</th>
                    <th scope="col">Contained</th>
                    <th scope="col">Server processing time to active block</th>
                  </tr>
                </thead>
                <tbody>
                  {report.runs.map((run, i) => (
                    <tr key={`${run.lab}-${run.started_at}`}>
                      <td>{i + 1}</td>
                      <td>{KIND[run.kind] ?? run.kind}</td>
                      <td>{run.completed ? "Yes" : `Failed: ${run.error ?? "unknown"}`}</td>
                      <td>{run.score ?? "Not recorded"}</td>
                      <td>{yesNo(run.detected)}</td>
                      <td>{run.kind === "attack" ? yesNo(run.contained) : "Does not apply"}</td>
                      <td>{typeof run.enforced_ms === "number" ? `${run.enforced_ms.toFixed(3)} ms` : "Does not apply"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </div>
  );
}
