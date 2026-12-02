---
name: disarm
description: Phase lever for the ~/bugcrowd hunt kernel — /disarm returns to DISARMED (ordinary session), clears all markers, stands guards down. This skill exists only so /disarm resolves as a command; the UserPromptExpansion ratchet (phase-ratchet.py) performs the transition and injects the authoritative [kernel] PHASE line. Do NOT act on your own — obey the PHASE the kernel reports.
disable-model-invocation: true
---

# /disarm — phase lever (kernel-driven, NOT an entry point)

Typing `/disarm` is handled by the kernel **phase ratchet**, not by this skill. The ratchet clears
the `.active-*` markers, disarms the hunt, sets `PHASE=DISARMED`, and injects a `[kernel] …` line.
Follow that line.

- Do **not** advance the phase yourself or write `rig/kernel/.phase` / the `.active-*` markers.
- DISARMED is an ordinary session — all guards stood down, no armed target. A later `/arm <target>`
  re-engages.
- If no `[kernel]` line appeared, tell jacob; do not assume the phase changed.
