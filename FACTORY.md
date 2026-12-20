# Factory

## Design

Team Axeon configured a three-seat autonomous software factory using Codex through BAND Desktop. The design separates planning, implementation and independent verification so that a successful build is not automatically treated as an accepted result.

## Seats and ownership

| Seat | Responsibility | Evidence |
| --- | --- | --- |
| Planner Codex | Translate specifications into assigned work and acceptance checks, coordinate handoffs and issue final verdicts. | Delivered complete specifications in direct handoffs and coordinated all four stages. |
| Builder Codex | Implement the service, test locally and hand off committed revisions. | Built all four stages and corrected defects before final acceptance. |
| Reviewer Codex | Independently verify exact commits and report organizer results separately. | Detected the Stage 1 latency failure and independently verified every completed stage. |

All three seats used Codex through BAND Desktop. The usage collector recorded `gpt-6.2-sol` across three sessions.

The reusable seat instructions are available in [mandates/](mandates/).

## Design choices and trade-offs

- Separate implementation and review responsibilities to reduce self-verification bias.
- Use exact Git commit identifiers to make handoffs and acceptance decisions traceable.
- Preserve earlier stage directories so each completed stage remains independently reproducible.
- Use generic mandates rather than embedding challenge-specific requirements in agent instructions.
- Run independent correctness, performance and durability checks in addition to the shipped organizer checks.

Independent review requires additional model usage and execution time, but it demonstrated its value by catching a performance failure that the shipped Stage 1 checks did not detect.

## Reproduce the workflow

1. Prepare a fresh Git result repository and a new BAND room.
2. Configure the three seats using the generic mandates and start fresh sessions with prior-run memory disabled.
3. Give the seats access to the result repository and required development tools.
4. Dispatch the current official stage specification to Planner.
5. Planner assigns work and sends the complete requirements directly to Builder and Reviewer.
6. Builder implements the stage, tests it, commits the result and posts its full SHA.
7. Reviewer independently verifies the exact revision and runs the organizer harness.
8. If verification fails, the agents exchange findings and produce a corrected revision.
9. Planner closes the stage after successful independent review.
10. Dispatch the next stage only after the previous stage is complete.

The official environment used Windows, Docker Desktop and Ubuntu 24.04 under WSL2.

From the organizer kit root, run:

```bash
python -m harness run --track exposure --repo <result-repo> --stage 4 --mode isolated
```

The repository path must be accessible from the environment running the harness.

## Autonomy and collaboration

The official room is named Exposure Final Run.

The full exported transcript contains 1,166 messages at the time of export, including four human text messages, one kickoff for each stage.

The agents coordinated implementation, testing, defect recovery and acceptance through direct handoffs and work assignments.

The full transcript is preserved in [room.json](room.json).

## What failed and how the factory recovered

The first Stage 1 revision, `296d6fa0dc54afe0e75c6fd209ddcbaedb6925ba`, passed all eight shipped organizer checks.

However, Reviewer independently tested mixed concurrent requests against a 180,000-exposure fixture. Requests exceeded the one-second response limit.

Planner kept the stage open. Builder reduced work under the request lock by grouping summary totals by fix-by day and reusing planning calculations for identical deployment inputs.

Reviewer then independently verified the corrected revision, `a5400a327b9d43b763645dcebc2fa9cec5b7288e`.

The corrected build passed 43 HTTP contract checks and 18 restart and state-transfer checks. All 750 full-volume requests completed within one second. Peak observed latency across Docker, WSL and Windows was 0.813 seconds.

The organizer harness again passed 8/8 Stage 1 checks.

During Stage 4, Builder also reported correcting a shared exposure-map bug and subsequently matching 21,600 randomized history and knowledge reads against independent replay.

## Stage results

| Stage | Final reviewed commit | Organizer checks | Independent verdict |
| --- | --- | --- | --- |
| 1 | `a5400a327b9d43b763645dcebc2fa9cec5b7288e` | 8/8 | PASS |
| 2 | `c0a459e4212f86a8b8693578e9c21ca6f95db76c` | 12/12 | PASS |
| 3 | `8408d99228bc9b903f8aba104e964059f1892ba8` | 6/6 | PASS |
| 4 | `d334f966c49d0166979bbc2238571a278ce77199` | 6/6 | PASS |

### Stage 2

Independent verification passed 100 HTTP checks, 17 version comparisons, Chromium dashboard checks, migration and durability tests. All 750 full-volume requests completed within one second, with peak latency of 0.8532 seconds.

### Stage 3

Independent verification passed 154 HTTP and migration checks, Chromium dashboard checks and 200 exhaustive small dependency graphs. All 750 full-volume requests completed within one second, with peak latency of 0.351 seconds.

### Stage 4

Independent verification passed 120 HTTP checks, Chromium dashboard checks, 8,400 replay comparisons, migration, restart and state transfer.

All 750 full-volume requests completed within one second at 50 in flight. Peak latency was 0.7534 seconds. Forced-stop readiness was 4.3359 seconds and fresh import completed in 4.3163 seconds.

The final isolated organizer harness passed all 32 shipped checks across four stages. Highest contiguous stage: 4. No blockers remained.

The shipped checks are not the complete held-back judging suite.

## Time and model usage

The first stage kickoff occurred on December 19, 2026 at 20:02:20 UTC. The final Stage 4 verdict arrived on December 20 at approximately 09:30 UTC.

Total elapsed time from first kickoff to final verdict was approximately 13 hours and 28 minutes, including an overnight pause between Stages 1 and 2.

The approximate combined stage execution windows were 1 hour and 35 minutes. This is an estimate based on kickoff and completion times, not continuous model execution time or the official judging tie-break duration.

| Metric | Recorded value |
| --- | --- |
| Model | gpt-6.2-sol |
| Sessions | 3 |
| Input tokens | 863,184 |
| Cache-write tokens | 0 |
| Cache-read tokens | 56,073,763 |
| Output tokens | 178,725 |

Source: [usage.json](usage.json), generated using the organizer usage collector.

Actual provider spend has not been verified. No monetary cost is claimed.

## Final outcome

The factory completed all four Exposure stages through autonomous agent collaboration, independent review and isolated organizer verification.

The final accepted service revision is `d334f966c49d0166979bbc2238571a278ce77199`.
