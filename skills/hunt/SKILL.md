---
name: hunt
description: Reference for the ~/bugcrowd hunter system's operating discipline (ledger-driven, one surface, dynamic testing, report last). NOTE — this is no longer a self-start entry point: a hunt is driven by the human phase ratchet (/arm → /hunt → /method → /begin). Do NOT arm a target, pick a method, or run a loop from this skill; follow the current PHASE the kernel reports.
---

# hunt — operating discipline (NOT an entry point)

**A hunt is driven by the human phase ratchet, not by this skill.** The human types the slash
commands; a `UserPromptExpansion` hook advances the phase; the model never arms, never advances a
phase, and never starts a loop on its own. If you loaded this skill, do **not** run a boot
sequence — read the current `PHASE=…` the kernel injected and act only within it.

The sequence the human drives (see `~/bugcrowd/rig/DESIGN.md`):

```
/arm <target>   → PHASE=ARMED   red light: local prep only (read scope, seed the ledger)
/hunt           → PHASE=HUNT    ask the human which method; do not choose
/method <name>  → PHASE=METHOD  load that method skill, finish prep   (or type /<method-name>)
/begin          → PHASE=RUNNING green light: the HUNT-LOOP runs
/release        → PHASE=REPORT  write VRT reports (separate session)
/disarm         → DISARMED      stand down
```

Phase enforcement is mechanical: `phase-guard` blocks every probe until RUNNING and refuses to let
the model advance the phase or write the guard markers. You cannot skip a gate.

## The one law (still in force)
**Progress = one executed probe against the target with a captured result, written to the ledger.**
Reading, summarizing, or describing what you *would* test is not progress and never counts as a
test. The `ledger-guard` Stop hook refuses to end a RUNNING session while any row is `OPEN`/`TESTING`
— close it (`CLOSED-safe` / `CLOSED-finding` with an evidence bundle) or mark it `BLOCKED` with the
exact blocker (second account, token, authed browser step, US-IP egress…) for jacob.

## In RUNNING, run the loop
Oldest `OPEN` row → scope-gate the asset (GREEN or STOP) → execute **one real probe** → write the
captured result to the row → a candidate finding goes through the EXIT gate
(`rig/verify/prove.py`, or `prove-idor.py` for access-control) into `targets/<name>/evidence/`.
Full operating behavior: `~/bugcrowd/rig/HUNT-LOOP.md`. Routing by surface:
`bug-hunting-orchestrator`. Write reports LAST, in a separate session.
