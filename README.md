# Exposure

**Event** Starfield Labs × BAND Dark Factory Buildathon 2026  
**Track** Exposure, Stage 1  
**Team Name:** Axeon

**Team Members:** Eldi, Muhammad Saif, Uzma Batool, Faihaj

**Reviewed service revision** `a5400a327b9d43b763645dcebc2fa9cec5b7288e`

Exposure is an HTTP service for tracking software deployments and their advisory exposure. It reports fleet risk and recommends which upgrades to apply within the available maintenance windows and slots. Stage 1 includes durable state, idempotent mutations, and state export and import.

## Run the service

Use Docker and follow the build and start instructions in [`stage-1/RUN.md`](stage-1/RUN.md).

## Verification

The organizer's shipped Stage 1 suite passed **8/8**. An independent review of the same revision passed **43 HTTP contract checks** and **18 restart and state-transfer checks**. In the reviewer's full-volume test, **750 requests** ran in batches of 50 with zero responses over one second. Peak observed latency across Docker, WSL, and Windows was **0.813 s**.

## Read this repository

- [`stage-1/`](stage-1/) contains the complete Stage 1 service.
- [`FACTORY.md`](FACTORY.md) describes the agent roles, handoffs, and review checkpoints.
- [`mandates/`](mandates/) contains the standing instructions for each seat.
- [`room.json`](room.json) records the official run, including the review finding and the fix.
- [`usage.json`](usage.json) records model usage for the three official sessions.
