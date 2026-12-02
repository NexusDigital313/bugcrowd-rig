---
name: arm
description: Phase lever for the ~/bugcrowd hunt kernel — /arm <target> ratchets DISARMED/METHOD/… → ARMED. This skill exists only so /arm resolves as a command; the UserPromptExpansion ratchet (phase-ratchet.py) performs the transition and injects the authoritative [kernel] PHASE line. Do NOT act on your own — obey the PHASE the kernel reports.
disable-model-invocation: true
---

# /arm — phase lever (kernel-driven, NOT an entry point)

Typing `/arm <target>` is handled by the kernel **phase ratchet**, not by this skill. The ratchet
validates the target, sets `PHASE=ARMED`, and injects a `[kernel] …` line that is the single source
of truth for what to do next. Follow that line and nothing else.

- Do **not** advance the phase yourself, run the ratchet, write `rig/kernel/.phase`, or touch the
  `.active-*` markers. Only the human-typed slash command may.
- ARMED is still **RED LIGHT**: local prep only — read the target's scope / RoE / notes and seed the
  coverage ledger. No request, scan, or probe touches the target until `/begin` → RUNNING.
- After reading prep, STOP and wait for the human to type `/hunt`.
- If no `[kernel]` line appeared after `/arm`, the transition was refused or the hook failed — tell
  jacob; do not improvise an arm.
