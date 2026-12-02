---
name: method
description: Phase lever for the ~/bugcrowd hunt kernel — /method <name> ratchets HUNT → METHOD and locks the method skill + surface. This skill exists only so /method resolves as a command; the UserPromptExpansion ratchet (phase-ratchet.py) performs the transition and injects the authoritative [kernel] PHASE line. Do NOT act on your own — obey the PHASE the kernel reports.
disable-model-invocation: true
---

# /method — phase lever (kernel-driven, NOT an entry point)

Typing `/method <name>` (or the collapsed form `/<method-name>`) is handled by the kernel **phase
ratchet**, not by this skill. The ratchet checks the method is a REGISTERED skill, sets
`PHASE=METHOD`, writes `.active-skill`, and injects a `[kernel] …` line. Follow that line.

- Do **not** advance the phase yourself or write `rig/kernel/.phase` / the `.active-*` markers.
- METHOD is still **RED LIGHT**. Load the named method skill and finish prep: make sure the target's
  `LEDGER-<surface>.tsv` exists and is seeded with OPEN rows. Then STOP and wait for `/begin`.
- If the ratchet refused because the method is "not a REGISTERED skill", the skill dir or its
  `SKILL.md` is missing/dangling under the active skills dir — register it (symlink the repo skill
  in, as its siblings are) and start a NEW session. Do not work around it.
- If no `[kernel]` line appeared, tell jacob; do not improvise.
