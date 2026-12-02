---
name: begin
description: Phase lever for the ~/bugcrowd hunt kernel — /begin ratchets METHOD → RUNNING (green light) and arms the ledger Stop-hook. This skill exists only so /begin resolves as a command; the UserPromptExpansion ratchet (phase-ratchet.py) performs the transition and injects the authoritative [kernel] PHASE line. Do NOT act on your own — obey the PHASE the kernel reports.
disable-model-invocation: true
---

# /begin — phase lever (kernel-driven, NOT an entry point)

Typing `/begin` is handled by the kernel **phase ratchet**, not by this skill. The ratchet checks
target+method+scope+ledger are all set, sets `PHASE=RUNNING`, arms the ledger-guard Stop hook, and
injects a `[kernel] …` line. Follow that line.

- Do **not** advance the phase yourself or write `rig/kernel/.phase` / the `.active-*` markers.
- RUNNING is **GREEN LIGHT**, but only for the armed target's in-scope assets via the scope-gate.
  Work the oldest OPEN ledger row: ONE fired probe, capture the real result to the row, route a
  candidate finding through the evidence rig (`rig/verify/prove.py`, or `prove-idor.py`).
- Stop at PoC with a benign marker. No exploitation, exfil, persistence, or DoS. Report LAST, in a
  separate session (`/release`).
- If no `[kernel]` line appeared, the transition was refused (target/method/scope/ledger not ready)
  — tell jacob; do not start probing.
