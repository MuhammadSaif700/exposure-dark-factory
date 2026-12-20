# Exposure

**Event:** Starfield Labs × BAND Dark Factory Buildathon 2026  
**Track:** Exposure — Stages 1–4 completed  
**Team Name:** Axeon  
**Team Members:** Eldi, Muhammad Saif, Uzma Batool, Faihaj  
**Final reviewed service revision:** `d334f966c49d0166979bbc2238571a278ce77199`

## Overview

Exposure is a software security and vulnerability management service built by an autonomous three-agent factory using BAND Desktop and Codex.

The service tracks software deployments, security advisories, dependency exposure, historical risk, and daily patch plans. It includes a browser dashboard, durable state, idempotent operations, and state export and import.

## Completed stages

| Stage | Capabilities | Organizer checks |
| --- | --- | --- |
| 1 | Deployments, advisories, scans, exposures and patch planning | 8/8 PASS |
| 2 | Four package ecosystems, grouped upgrades and browser dashboard | 12/12 PASS |
| 3 | Dependency-aware exposure and historical queries | 6/6 PASS |
| 4 | Advisory amendments and withdrawals, late scans, historical knowledge and accepted risk | 6/6 PASS |

All 32 shipped organizer checks passed in isolated mode. The highest contiguous completed stage is 4.

## Independent verification

| Stage | Reviewed commit | Peak observed latency |
| --- | --- | --- |
| 1 | `a5400a327b9d43b763645dcebc2fa9cec5b7288e` | 0.813 s |
| 2 | `c0a459e4212f86a8b8693578e9c21ca6f95db76c` | 0.8532 s |
| 3 | `8408d99228bc9b903f8aba104e964059f1892ba8` | 0.351 s |
| 4 | `d334f966c49d0166979bbc2238571a278ce77199` | 0.7534 s |

The final independent review passed 120 HTTP checks, Chromium dashboard checks, 8,400 replay comparisons, migration, restart and state-transfer checks.

All 750 full-volume Stage 4 requests completed within one second with 50 requests in flight. No blockers remained at the final handoff.

These results describe shipped organizer checks and independent agent verification, not the held-back judging results.

## Run the service

Use Docker and follow the instructions for the desired stage:

- [Stage 1](stage-1/RUN.md)
- [Stage 2](stage-2/RUN.md)
- [Stage 3](stage-3/RUN.md)
- [Stage 4](stage-4/RUN.md)

Stage 4 is the latest completed version.

## The autonomous factory

Three Codex seats collaborated through BAND Desktop:

- Planner Codex
- Builder Codex
- Reviewer Codex

The official room records four human stage kickoff messages and the subsequent agent handoffs, implementation, review and recovery.

## Repository contents

- [stage-1/](stage-1/) — Stage 1 service
- [stage-2/](stage-2/) — Stage 2 service and dashboard
- [stage-3/](stage-3/) — Stage 3 service
- [stage-4/](stage-4/) — Final Stage 4 service
- [FACTORY.md](FACTORY.md) — Factory design, workflow and verification
- [mandates/](mandates/) — Generic agent instructions
- [room.json](room.json) — Full official BAND room transcript
- [usage.json](usage.json) — Recorded model usage
