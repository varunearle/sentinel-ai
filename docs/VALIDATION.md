# Validation for v1.0

All of this was run on 22 December 2026 (IST) on our own simulated system. "NOT RUN" means exactly that.

## Summary

| Check | Result | Evidence |
| --- | --- | --- |
| Backend tests | 367 passed, 0 failed | [backend-tests.txt](checkpoint-5/backend-tests.txt) |
| Browser tests, local | 54 passed, 0 failed | [browser-tests-local.txt](checkpoint-5/browser-tests-local.txt) |
| Browser tests, live site | 50 of 54 passed. The other 4 lost their connection when this computer changed networks, and passed in a [rerun](checkpoint-5/browser-tests-live-rerun.txt) | [browser-tests-live.txt](checkpoint-5/browser-tests-live.txt) |
| 23 release scenarios on the live site, laptop and phone size | 23 of 23 on both sizes | [live-walk.txt](checkpoint-5/live-walk.txt) and pictures |
| README followed in a clean clone | installs, builds and starts. Backend 363 of 363, browser 52 of 53, see below | below |
| Known problems in dependencies | none found by `pip-audit` and `npm audit` | below |
| Secrets in the whole Git history | none found | below |
| Real AI report, live site | 3 of 3 checked reports accepted with `gemini-3.5-flash-lite`, added after v1.0 | below |
| 40 visitors at once | 40 of 40 finished, slowly | [load-40-visitors.json](checkpoint-5/load-40-visitors.json) |
| Real cold start of the server | **NOT RUN**, see below | below |

## Benchmark

- Run `20261222-112557`, 22 December 2026, 16:55:57 IST, on the live server, version `1e2c7c0c9bf3`
- 70 runs, 0 failed: 30 attacks, 30 guest visits, 10 infected owner's phones
- 30 of 30 attacks detected and contained. 0 of 30 guest visits raised an alert. 0 of 10 owner's phones blocked without asking. 60 of 60 test requests as expected
- Server processing time to an active block: median 0.185 ms (from 0.152 to 0.326), 30 runs
- Server processing time to a confirmed block: median 0.220 ms (from 0.181 to 84.904), 30 runs. The slowest run is kept
- Clock: `time.perf_counter_ns`, start and end in the same process. No network time
- Script SHA-256: `3e0a202434051addd39c7b64b294009491e7feb58eea43e58c0e605cc21c4640`
- [Script](../frontend/public/evidence/20261222-112557/benchmark.py.txt), [output](../frontend/public/evidence/20261222-112557/output.txt), [data](../frontend/public/evidence/20261222-112557/results.json), and the [Results page](https://sentinel-ai-eight-psi.vercel.app/results)

The older benchmark `20261222-100254` used wall-clock time and an older version. Its times are not comparable and are not
shown on the Results page.

## Load tests on the live server

Made with `backend/load_test.py`. All visitors used one computer and so **one network address**. We have not tested 40
visitors on 40 different addresses.

| Test | Version | Labs opened | Visits finished | Isolation held | Refused | Server errors | Attack step, half within / slowest | News, half within / slowest |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 40 visitors, before the fix | `8688626a2e01` | 40 of 40 | 20 of 40 | 40 of 40 | 20 | 0 | 2.5 s / 4.7 s | 2.2 s / 5.9 s |
| 40 visitors, after the fix | `78f48ed3d5eb` | 40 of 40 | 40 of 40 | 40 of 40 | 0 | 0 | 3.7 s / 9.4 s | 3.1 s / 9.0 s |
| 15 visitors and one who sends too much | `78f48ed3d5eb` | 15 of 15 | 15 of 15 | 15 of 15 | 0 | 0 | 1.4 s / 3.2 s | 1.1 s / 5.0 s |

The visitor who sent 10 requests a second was refused 111 times. Nobody else was refused.

The load tests ran on the versions in the table. The release adds only small changes to report checks and pages after them.

- Every visitor opened a lab, ran the guided demo with its pauses while asking for news every two seconds, reset, answered an
  approval, and tried to approve an action in a neighbour's lab with their own key. Every such try was refused.
- **Slow answers.** The free server has a small share of a processor. With 40 full demos at once, half of the answers took more than
  3 seconds. Nothing failed, but the dashboard feels slow. A bigger server is the fix.
- **A problem this test found.** In the first run 20 of 40 owners could not answer their approval, because the attack
  steps of others on the same address had used up the shared limit. Decisions now have their own limit. The first result
  is kept in [load-40-visitors-before-fix.json](checkpoint-5/load-40-visitors-before-fix.json).

### Changed limits, and what they cost in safety

| Limit | Before | Now | Why, and the price |
| --- | --- | --- | --- |
| New labs a minute, per address | 20 | 60 | A class of 40 on one Wi-Fi arrives together. One address can now make the server do about 3 times as much start-up work |
| Labs held, per address | 40 | 60 of 100 | Room for reloads. One address can still never hold all labs, and when labs run out the address holding the most gives way first |
| Resets a minute, per address | 300 | 100 | Lowered, because a reset checks all devices again |
| Owner's decisions | shared with attack steps | counted apart, same size | A busy neighbour cannot stop an owner |

Limits for each lab, for scans and for AI use did not change. Risk points, thresholds and gateway rules did not change.

## Cold start

**NOT RUN.** After 17 minutes without traffic the first try ended before the page had loaded, so it measured nothing. A
second try was stopped to finish the release in time. The page's waking message, its retry button and the "not live"
mark are covered only by browser tests that delay or cut the connection. That is not a real cold start.

## Security

A security review and a code review of all changes found **no critical or high code problem**. These findings were fixed, and the ones we
accepted are listed below the table:

| Severity | Finding | Fix |
| --- | --- | --- |
| Medium | Hidden characters could split a word, so an AI report could pass a check and show a false sentence | The text that is shown is the text that is checked |
| Medium | One careful word ("could") switched the checks off for a whole sentence | Only the part of the sentence with that word counts as a guess |
| Medium | Some wordings of a false break-in or opened lock passed | More wordings are refused |
| Low | Links and contact details could appear in an AI report | Refused |
| Low | Resets went around the limit for scans | Own, lower limit |
| Low | A very long AI report could hold up the server for half a second | At most 12 sentences for each statement |
| Low | A device that stopped answering was described from its earlier check | Said to be unknown |

Known and accepted:

- **Medium:** the counters for AI use are in memory, so a restart clears them. Set a spend limit at the provider.
- **Medium:** checks of AI text look for known kinds of false statement. Other false sentences can pass. The AI cannot
  act, so this can mislead a reader but not the defence.
- **Low:** a person with many network addresses could fill the 100 labs.
- **Low:** the lab key is kept in the browser's local storage.

**Dependencies:** `pip-audit` on `requirements-dev.txt` and `npm audit` found no known vulnerabilities.

**Secrets:** every object in the repository, deleted files included, was searched for Anthropic, Google, GitHub, Vercel, Render,
AWS and Slack key formats, private keys, signed tokens, and values assigned to names like "secret" or "password". Also
commit messages and file names. Only made-up test values were found, such as `secret-a`. `.env` files were never
committed, only `frontend/.env.example`, which holds a local address.

## Prompt injection

Instructions were planted in a device's name and in login fields, and the AI was replaced by one that obeys them. It could
not act, a report with a false claim was dropped, and the attacker stayed blocked. Planted text reaches the AI
only as marked data. Visitors of the live site cannot type any free text. These tests are in `test_agent.py`,
`test_facts.py` and `test_gemini.py`.

## AI providers

This part was added after the v1.0 tag, on the same day, when a Google key was set on the live server. The backend code did not change.

- **`gemini-helium`: no report.** In 4 attacks between 17:28 and 17:40 IST, Google answered with errors or too slowly. A direct
  call from our computer gave the reason: 503, high demand. Fixed rules wrote the report where the AI failed, and the
  attacker was blocked every time.
- **`gemini-3.5-flash-lite`: works.** From 17:49 IST we read 3 reports in 3 separate labs. All passed the report checks, cited
  stored events and recommended the block that the fixed rules had already made. They took 7.3, 9.0 and 19.9 seconds.
  It looked up no further records with its tools, so the tool loop is still tested only with made-up answers.
- Then all release scenarios passed again on the live site, on laptop and phone size:
  [live-walk-ai.txt](checkpoint-5/live-walk-ai.txt), [laptop picture](checkpoint-5/desktop-ai-report.png),
  [phone picture](checkpoint-5/mobile-ai-report.png).
- That check showed one flaw: step "Investigate" was empty when the AI looked up nothing. The page now says so. After the
  fix, 367 of 367 [backend tests](checkpoint-5/backend-tests-ai.txt) and 54 of 54
  [browser tests](checkpoint-5/browser-tests-local-ai.txt) passed on our computer.
- **Reports often refused, found after v2.1 was published.** Of the first 6 runs we checked on the live site, 2 reports came
  from the AI. A check with the real key, 6 simulated attacks on our computer, gave 1 of 6 accepted. Causes: Google
  answered 503, high demand (4 of 6), and one report broke size rules the AI was never told (68 events in one statement,
  nothing under "uncertain"). Now the AI is told these rules, a statement may cite up to 200 events, each still checked,
  and a 503 is tried again up to four times. The same check then gave **6 of 6 accepted**, in 4 of them after a 503.
  Six runs are too few for an exact rate, and when Google stays overloaded the fixed rules still write the report.
- Three reports show that it works. They do not measure how good or how reliable the AI is.
- **Anthropic: NOT RUN** with a real key.

Before that, both providers were tested with their real libraries and made-up
answers: tool calls, a good report, planted instructions, errors 401, 403, 429 and 500, a timeout, broken and cut-off
answers, and too many tool calls. In each failure the fixed rules wrote the report, and the block stayed.

## Clean clone

The repository was cloned to an empty folder and the README was followed: new Python environment, packages, tests, `npm ci`,
build, both servers started, a lab created. Then all browser tests ran in that copy.
This was on an earlier commit: 363 of 363 backend tests and 52 of 53 browser tests passed. The failing one needed the final
benchmark, which did not exist yet. It passes in the final local run. The clean clone was not repeated after that. It was the same computer, so Python, Node
and Chrome were already installed.

## Virtual hardware (released in v2.0)

- Backend tests: 396 of 396, 29 of them new ([output](checkpoint-6/backend-tests.txt)).
- Browser tests on our computer: 74 of 74, 20 of them new ([output](checkpoint-6/browser-tests-local.txt)). Six of them
  run the compiled firmware itself.
- A security review found one medium and three low problems. All four are fixed, three with new backend tests and one
  with a changed browser test. The medium one: after the owner opened the door, an AI report could have said that the fake key opened it.
- The page knows the lock's pairing key, so the lock board's own key check shows how a lock behaves. It is not a security
  boundary. The gateway and the simulated lock on the server decide.

## v2.0 on the public site

Checked on 22 December 2026 at https://sentinel-ai-eight-psi.vercel.app, at 1366x768 and 390x844, after the backend
reported version `1dc44802aea5`. The guided demo ran to the end in the 3D home, the door stayed shut for the fake key,
opened and closed for the owner, and the Hardware tab opened. No page errors. 396 of 396 backend tests and 87 of 87
browser tests passed on our computer before the release.

## v2.1 on the public site

Checked on 22 December 2026 at https://sentinel-ai-eight-psi.vercel.app, after the backend reported version
`1de28af25370`. The guided demo ran to the end at 1366x768 and 390x844, the door stayed shut for the fake key and opened
and closed for the owner. An owner decision was approved and undone in full screen, with the simulation label in sight.
The Results page opened and four of its data files matched the repository. No page errors. Before the release, 425 of 425
backend tests passed on our computer. In the full browser run 93 of 94 passed. The other was a test that clicked in the
moment in which clicks are now ignored. It was corrected and passed when its file was run again.

## v2.3: the 3D demo has a start and an end

In one timed run on our computer the guided demo finished after 20.2 seconds and its last movement ended at 23.8 seconds.
There were five movements, and each one belonged to a stored gateway event. In the 28 seconds after the last one nothing
moved, while the gateway recorded eight more routine events. The routine traffic of the house is no longer drawn in 3D. It
is in the Gateway Log and on the 2D map. The box "What is going on" says what each part shows and keeps the owner's Undo,
Approve and Reject. 101 of 101 browser tests passed.

On the public site (22 December 2026, one timed run at laptop size) the demo finished after 22.6 seconds and the last
movement ended at 26.2 seconds. Nothing moved in the 26 seconds after it, while the gateway recorded seven more events.
When the view came back from the camera comparison, the signal of part 2 was drawn again for 0.2 seconds before part 3
began. Two more runs, at laptop and phone size, ended with the shield, a still picture and no page errors.

## v2.2.1: the gateway is easy to see in the 3D home

A visitor thought that signals skip the gateway and repeat. A recording showed that every path did pass the gateway, but
the "Router" label covered the "Gateway" label, two close-ups left the gateway outside the picture, and new everyday
requests, one about every 4 seconds, looked like the attack repeating. Now the gateway label goes first, the gateway lights
up as a signal passes, the demo's camera keeps it in view, and everyday traffic is fainter and named as such. The router
is called "Hub", like in the rest of the app. 100 of 100 browser tests passed on our computer.

On the public site, checked the same day at laptop and phone size: the demo ran to the end, the gateway was named in all
618 looks at the house, every effect appeared, and there were no page errors. Both reports came from the AI. The server
code did not change.

## v2.2: attack effects in the 3D home

Checked on 22 December 2026 on our computer. 99 of 99 browser tests passed. Every effect is started by a recorded event:
the scan lights only devices that answered, the fake key appears only where the record has it, and the shield appears
only for a request the gateway stopped. The effects change nothing in detection, scores or blocking. In a filmed run of
the guided demo at 1366 by 768 the scene took about 17 ms a frame on our Mac. With reduced motion the results are shown
without movement. Not tried on a real phone or a slower laptop.

On the public site, checked the same day: the guided demo ran to the end at laptop and phone size, every effect appeared,
the door stayed shut for the fake key, and there were no page errors. Only the website changed. The server code is the same
as in v2.1.1, so the server still reports version `4c18cfe9f9be`.

AI reports in four runs on the public server: two came from the AI. In the other two the fixed-rule report was still shown
when we stopped watching, after about 17 and 63 seconds. When the attack moves on while the AI is writing, a second AI run
starts with the newer evidence. A report can then take longer than 45 seconds, and one demo can use two AI runs.

## v2.1.1 on the public site: the AI report fix

Checked on 22 December 2026 after the backend reported version `4c18cfe9f9be`. The guided demo ran to the end at both
sizes with no page errors. In the first three attacks sent straight to the server, two reports came from the AI. The
third got an error from Google that was not the overload answer, while five demos ran within about a minute. The cause is
not known. Fixed rules wrote that report, and the attacker was blocked every time. Before the release, 429 of 429
backend and 94 of 94 browser tests passed on our computer.

## Accuracy on harder cases (released in v2.1)

20 harder attacks and 20 suspicious normal days, committed (`fc5c45f`) before any rule changed. A fixed seed put one of
each pair in the tuning half and the other in the final half. The rules were frozen in `edf4ce6`, and the final half ran
once after that. Each case ran 5 times.

| Measure | Final test, before | Final test, after | Tuning half, before | Tuning half, after |
| --- | --- | --- | --- | --- |
| Attacks caught | 2 of 10 | **6 of 10** | 2 of 10 | 10 of 10 |
| Attacks missed | 8 of 10 | **4 of 10** | 8 of 10 | 0 of 10 |
| False alarms | 0 of 10 | **0 of 10** | 0 of 10 | 0 of 10 |
| Attacks with an automatic block | 0 | 0 | 1 | 1 |

- Still missed: two passwords each on two devices, one password per device over an hour, an infected bulb that tries two
  neighbours, and an attacker who stays just below both limits.
- The one block came 20 minutes after that attack began, in the request that used the fake key. The new signals only
  raise alerts.
- One team wrote both the rules and the cases, so the final test is easier than a stranger's attack.
- The demo attack keeps its scores: 15, 65, 65, 80.

IoT-23, a public research dataset (CC BY 4.0), nine text logs, 806 cases of 10 minutes, 231 of them attacks:

| Measure | Our two scan limits | Logistic regression, not in the product |
| --- | --- | --- |
| Found | 16 (6.9%) | 227 (98.3%) |
| Missed | 215 | 4 |
| False alarms | 50 of 575 | 29 of 575 |
| Precision | 24.2% | 88.7% |

220 of the model's 227 hits come from two captures, and it raised false alarms in 13 of 35 cases of the Amazon Echo.
Only the scan limits could be tested, see the Results page. Repeat with `python -m accuracy.evaluate after --half tuning
--try` and `python -I accuracy/iot23.py FOLDER` in `backend`. Files are in `backend/accuracy`.

## Security review of v2.0 and v2.1 (released in v2.1)

Two read-only reviews by AI agents, one of the server and one of the website, of everything since v1.0.1. The two main
findings were reproduced before they were fixed.

| Finding | Fix | Check |
| --- | --- | --- |
| 3D view: a decision button could move under the pointer, so a click on Approve could undo the attacker's diversion | Buttons ignore clicks for 0.8 s after the list changes, also in the Investigation tab | Browser test in 3D and 2D that clicks at that moment |
| A guest beside an active attacker could be diverted as its partner | The shared signals need a fair part from everyone, and half of the work without the busiest device | Test with that guest, fails on the old rules |
| Full screen hid the "Controlled simulation" label | The label is shown in full screen | Browser test |
| No limit on actions of all visitors together | 300 a minute for everybody, 200 for one address. Decisions are counted apart | Two server tests |
| No licence notices for included software | Added to the Terms page | Read |
| Two labels in the Hardware tab could sound like real devices | Reworded | Read |

The rules changed after the final test had been run, so the harder cases were repeated as a check, not as a new fair
test: 6 of 10 caught, the same 4 missed, no false alarms. One shared attack is noticed 25 s later (200 s instead of
175 s), which moves the median from 92.5 s to 105 s. The tuning half is identical. Files: `after-review-*.json`.

Not checked: the live site's settings, known vulnerabilities of the Python packages, and load on the hosted server.

## Bigger 3D home (released in v2.1)

Share of the window covered by the 3D scene, also during the guided demo, and drawing speed while turning the house.
One Mac with an M4 chip, Chrome without a window ([output](big-3d-home/size-and-speed.txt), pictures in the same folder):

| Window | 3D scene | Share | Speed |
| --- | --- | --- | --- |
| 1366x768 | 946x564 | 50.9% | 60 frames per second |
| 1440x900 | 1020x696 | 54.8% | 60 frames per second |
| 1920x1080 | 1260x876 | 53.2% | 60 frames per second |

A phone keeps the 2D map first. Slower computers and real phones were not measured.

## 3D home (released in v2.0)

- Backend tests: 396 of 396 ([output](3d-home/backend-tests.txt)). Browser tests on our computer: 87 of 87, 13 of them
  new ([output](3d-home/browser-tests-local.txt)).
- The house was drawn from Anudeep's original files and from the files here, side by side, in 12 views. At most 63 of
  540,000 pixels differed ([output](3d-home/same-house.txt)). Path lines and labels were not part of this comparison.
- First page: 228.8 KB before, 232.0 KB after. The press on "3D home" loads 150.9 KB more. Sizes are as sent over the network.
- One Mac with an M4 chip, Chrome without a window: first 3D picture after about 0.5 seconds, 59 to 60 frames per second
  while turning. Slower computers and real phones were not measured.

## Not tested

- Real devices, a real router, and real home traffic
- A real phone, and a screen reader. Phone size was tested in desktop Chrome
- Browsers other than Chrome
- 40 visitors from different network addresses
