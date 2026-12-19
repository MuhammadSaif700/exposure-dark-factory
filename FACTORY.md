# Factory

## Seats and ownership

| Seat | Responsibility | Evidence in the official room |
| --- | --- | --- |
| Planner Codex | Turn the stage spec into assigned work and acceptance checks. Route findings and issue the final verdict. | Sent the complete Stage 1 requirements in numbered handoffs, assigned the latency fix, and closed the stage after independent review. |
| Builder Codex | Implement the service, run scoped checks, and hand off committed revisions. | Handed off the first build and then committed the performance fix after reproducing the reviewer's failure. |
| Reviewer Codex | Build the exact commit in a clean checkout, test independently, and report the organizer harness separately. | Reproduced the timeout under mixed load, returned the issue to Builder, and rechecked the replacement commit. |

All three seats used Codex through BAND Desktop. The usage report recorded `gpt-6.2-sol` across all three sessions. The seat instructions are in [`mandates/`](mandates/).

## How to reproduce the workflow

1. Prepare a fresh Git result repository and a new BAND room. Configure the three seats with the generic mandates and start fresh sessions with prior-run memory disabled. Give the seats access to the result repository and the tools they will use. The official run used Windows, Docker Desktop, and Ubuntu 24.04 under WSL2 for the organizer harness.
2. Send one kickoff message to Planner with the current-stage spec, result path, and harness command. Planner passes the full requirements directly to Builder and Reviewer, splitting long handoffs into numbered messages. This gives each seat the same contract and makes the handoffs visible in the room export.
3. Builder commits the service and posts its SHA. Reviewer builds that exact revision from a clean checkout. An independent check covers correctness, performance, recovery, and state transfer. The organizer suite is recorded separately.
4. When Reviewer finds a failure, Builder receives the reproducer and returns a new SHA. Planner closes the stage after the review of that replacement commit. The official room contains one human message, the kickoff.

From the organizer kit root, the Stage 1 check is `python -m harness run --track exposure --repo <result-repo> --stage 1 --mode isolated`. The result repository path must be accessible from the environment that runs the harness.

## What failed and how the factory caught it

The first service revision, `296d6fa0dc54afe0e75c6fd209ddcbaedb6925ba`, passed the eight shipped checks. The independent reviewer also tested batches of 50 concurrent requests mixing a large plan, summaries, and exposure pages against a 180,000-exposure fixture. Requests exceeded the one-second limit, so Planner kept the stage open.

Builder reduced work under the request lock by grouping summary totals by fix-by day and reusing planning calculations for identical deployment inputs. Reviewer then tested `a5400a327b9d43b763645dcebc2fa9cec5b7288e` in a clean checkout. The detached build passed 43 HTTP contract checks and 18 restart and state-transfer checks. Across 750 requests, the observed maxima were 0.279 s inside Docker, 0.266 s from WSL, and 0.813 s from Windows, with zero requests over one second. The organizer harness again passed 8/8 shipped Stage 1 checks.

## Time and usage

The official room records about **24 minutes 32 seconds** from kickoff to Planner's final report. The organizer usage collector counted **51,914 output tokens** across **three sessions**. See [`usage.json`](usage.json) for the recorded breakdown. Provider spend has yet to be verified.
