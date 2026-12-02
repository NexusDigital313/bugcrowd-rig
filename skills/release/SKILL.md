---
name: release
description: Phase lever for the ~/bugcrowd hunt kernel — /release ratchets RUNNING → REPORT, disarms the hunt, and moves to write-up. This skill exists only so /release resolves as a command; the UserPromptExpansion ratchet (phase-ratchet.py) performs the transition and injects the authoritative [kernel] PHASE line. Do NOT act on your own — obey the PHASE the kernel reports.
disable-model-invocation: true
---

# /release — phase lever (kernel-driven, NOT an entry point)

Typing `/release` is handled by the kernel **phase ratchet**, not by this skill. The ratchet sets
`PHASE=REPORT`, disarms the hunt / releases the Stop hook, and injects a `[kernel] …` line. Follow
that line.

- Do **not** advance the phase yourself or write `rig/kernel/.phase` / the `.active-*` markers.
- REPORT is **no probing**. Write VRT reports from the evidence bundles — one vuln class per report,
  impact first, exact repro, root cause + fix, VRT rank.
- If no `[kernel]` line appeared, tell jacob; do not improvise.
