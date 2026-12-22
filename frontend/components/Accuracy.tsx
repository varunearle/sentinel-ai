import { casesOf, compare, dataset, FILES, type Half, percent, runsPerCase } from "@/lib/accuracy";

const MEASURES = [
  ["caught", "Attacks caught", "Every run raised an alert (score 25 or more) for an attacking device."],
  ["missed", "Attacks missed", "At least one run raised no alert."],
  ["falseAlarms", "False alarms", "Normal days on which any device got an alert or a response."],
  ["timeToAlert", "Time to first alert", "Median of the caught attacks, from the attack's first request, in simulated time."],
  ["blocked", "Attacks that led to an automatic block", "An unknown device was blocked in every run."],
  ["timeToBlock", "Time to block", "Median of the blocked attacks, from the attack's first request, in simulated time."],
] as const;

const TESTABLE: [string, string, string][] = [
  ["Network scanning, fast and slow", "Yes", "The logs show who contacted which address, when, and whether it answered."],
  ["Shared scanning", "No", "Each capture has one infected device."],
  ["Unusual or repeated outbound traffic", "No", "Needs a list of the servers each device normally uses. The data has none."],
  ["Login failures and password guessing", "No", "The logs do not show logins inside a connection."],
  ["Unexpected device traffic, stored files", "No", "Needs the owner's list of devices and the requested pages."],
  ["Decoy contact and fake key", "No", "There was no decoy of ours in those networks."],
];

function Compare({ half, title }: { half: Half; title: string }) {
  const { before, after } = compare(half);
  return (
    <div className="table" tabIndex={0} role="region" aria-label={`${title} table`}>
      <table className="compare">
        <caption>{title}</caption>
        <thead>
          <tr>
            <th scope="col">Measure</th>
            <th scope="col">Before</th>
            <th scope="col">After</th>
            <th scope="col">What it means</th>
          </tr>
        </thead>
        <tbody>
          {MEASURES.map(([key, name, meaning]) => (
            <tr key={key}>
              <th scope="row">{name}</th>
              <td className="num">{before[key]}</td>
              <td className="num">{after[key]}</td>
              <td>{meaning}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Cases({ half, title }: { half: Half; title: string }) {
  return (
    <div className="table" tabIndex={0} role="region" aria-label={`${title} table`}>
      <table>
        <caption>{title}</caption>
        <thead>
          <tr>
            <th scope="col">What happened</th>
            <th scope="col">Kind</th>
            <th scope="col">Before</th>
            <th scope="col">After</th>
            <th scope="col">First alert</th>
          </tr>
        </thead>
        <tbody>
          {casesOf(half).map((c) => (
            <tr key={c.id}>
              <th scope="row">{c.title}</th>
              <td>{c.attack ? "Attack" : "Normal"}</td>
              <td>
                {c.before.result}, score {c.before.score}
              </td>
              <td className={c.after.result === "Missed" || c.after.result === "False alarm" ? "bad" : undefined}>
                {c.after.result}, score {c.after.score}
              </td>
              <td>{c.after.alert ?? "None"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function HarderCases() {
  return (
    <section aria-labelledby="harder">
      <h2 id="harder">Harder attacks and suspicious normal days</h2>
      <p>
        <span className="label">Controlled simulation</span>
      </p>
      <p>
        We wrote 20 attacks that try to stay unnoticed and 20 normal days that look suspicious, before changing any rule.
        Half were used to improve the rules. The other half were kept aside and run once at the end. That final test is
        the fair number. Each case ran {runsPerCase} times with different addresses.
      </p>
      <Compare half="final" title="Final test, not used to improve the rules" />
      <Cases half="final" title="Every case of the final test, with the misses" />
      <p>
        The time to the first alert is longer after the change because slow attacks that were never noticed before are now
        part of it. The attacks caught before are caught just as fast.
      </p>
      <p>
        A security review later found that a guest could be diverted for what an attacker did, so the two signals about
        devices working together were made stricter. We repeated the same cases to check this:{" "}
        <a href="/evidence/accuracy/after-review-final.json">the same attacks were caught and missed</a>, still without a false
        alarm, and one shared attack was noticed 25 seconds later. The table keeps the first run, because a repeat is not a fair
        test.
      </p>
      <p>
        The new signals raise an alert. None of them can block a device on its own, so these quiet attacks are shown to the
        owner and not stopped by themselves. Household devices still need the owner&apos;s approval.
      </p>
      <p>
        One team wrote the rules and all the cases, so both halves are easier than an attack by a stranger would be.
        Twenty cases are also too few for an exact rate.
      </p>
      <details>
        <summary>The half used to improve the rules</summary>
        <Compare half="tuning" title="Tuning half, which the rules were fitted to" />
        <Cases half="tuning" title="Every case of the tuning half" />
      </details>
      <p>
        Files: <a href={`${FILES}/cases.py.txt`}>all 40 cases</a>, <a href={`${FILES}/split.py.txt`}>how they were split</a>,{" "}
        <a href={`${FILES}/evaluate.py.txt`}>how they were measured</a>, <a href={`${FILES}/before-final.json`}>before</a> and{" "}
        <a href={`${FILES}/after-final.json`}>after</a>.
      </p>
    </section>
  );
}

export function RecordedTraffic() {
  const { rule, model } = dataset;
  const rows: [string, string | number, string | number][] = [
    ["Attack cases found", `${rule.attacks_found} of ${dataset.attack_cases}`, `${model.attacks_found} of ${dataset.attack_cases}`],
    ["Attack cases missed", rule.attacks_missed, model.attacks_missed],
    ["False alarms", `${rule.false_alarms} of ${dataset.cases - dataset.attack_cases}`, `${model.false_alarms} of ${dataset.cases - dataset.attack_cases}`],
    ["Recall, the share of attacks found", percent(rule.recall), percent(model.recall)],
    ["Precision, the share of alerts that were right", percent(rule.precision), percent(model.precision)],
  ];
  return (
    <section aria-labelledby="recorded">
      <h2 id="recorded">Recorded traffic from real devices</h2>
      <p>
        <span className="label">Research dataset, not live and not our home</span>
      </p>
      <p>
        IoT-23 holds traffic recorded from real and infected devices in a laboratory. We used the connection logs of{" "}
        {dataset.files.length} of its captures. One case is one device during {dataset.minutes_per_case} minutes, {dataset.cases} cases in all.
      </p>
      <div className="table" tabIndex={0} role="region" aria-label="IoT-23 results table">
        <table className="compare">
          <thead>
            <tr>
              <th scope="col">Measure</th>
              <th scope="col">Our scan limits</th>
              <th scope="col">Simple trained model</th>
            </tr>
          </thead>
          <tbody>
            {rows.map(([name, ours, trained]) => (
              <tr key={name}>
                <th scope="row">{name}</th>
                <td className="num">{ours}</td>
                <td className="num">{trained}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p>
        <strong>Our scan limits do badly here.</strong> Most attacks in these captures are infected devices calling their
        controller or flooding one address. That is not a search through a network, so a scan limit does not see it. There is almost no wide search in these captures: even
        the connections labelled as a port scan went to only 2 addresses. The
        signal meant for such calls needs a list of normal servers, which this data does not have, so it was not tested.
      </p>
      <p>
        The trained model is not part of SENTINEL. It does much better, but most of its hits come from two captures with
        long, regular calls, and it raised false alarms on the Amazon Echo. With only 3 normal devices this says little
        about other homes. If it is ever added, it may only raise an alert, never block.
      </p>
      <div className="table" tabIndex={0} role="region" aria-label="IoT-23 captures table">
        <table>
          <caption>Every capture, found or missed by our limits and by the model</caption>
          <thead>
            <tr>
              <th scope="col">Capture</th>
              <th scope="col">Attack cases</th>
              <th scope="col">Found by our limits</th>
              <th scope="col">Found by the model</th>
              <th scope="col">Normal cases</th>
              <th scope="col">Our false alarms</th>
              <th scope="col">Model false alarms</th>
            </tr>
          </thead>
          <tbody>
            {dataset.by_capture.map((c) => (
              <tr key={c.capture}>
                <th scope="row">
                  {c.capture.replace("CTU-", "")}, {c.device}
                </th>
                <td>{c.rule.attacks_found + c.rule.attacks_missed}</td>
                <td>{c.rule.attacks_found}</td>
                <td>{c.model.attacks_found}</td>
                <td>{c.rule.false_alarms + c.rule.correctly_quiet}</td>
                <td>{c.rule.false_alarms}</td>
                <td>{c.model.false_alarms}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="table" tabIndex={0} role="region" aria-label="Signals this data can test table">
        <table>
          <caption>Which of our signals this data can test</caption>
          <thead>
            <tr>
              <th scope="col">Signal</th>
              <th scope="col">Testable</th>
              <th scope="col">Why</th>
            </tr>
          </thead>
          <tbody>
            {TESTABLE.map(([signal, can, why]) => (
              <tr key={signal}>
                <th scope="row">{signal}</th>
                <td>{can}</td>
                <td>{why}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p>
        Method: a connection nobody answered counts as a probe. The model is a logistic regression on five numbers per
        case, and each capture was judged by a model that had never seen it. Only text logs were used, no malware.
      </p>
      <p>
        Source: {dataset.authors}, {dataset.dataset}, <a href={`https://doi.org/${dataset.doi}`}>doi {dataset.doi}</a>, licence{" "}
        {dataset.licence}. Files: <a href={`${FILES}/iot23.py.txt`}>the script</a> and{" "}
        <a href={`${FILES}/iot23.json`}>its result, with the source and checksum of every log</a>.
      </p>
    </section>
  );
}
