---
description: Checkpoint the session for a clean /clear — commit all rig work, refresh the resume docs, verify green, and prove nothing is uncommitted before the next session.
---
Run the HANDOFF checklist and report a **verifiable** result. The next session resumes from files on
disk ONLY (CLAUDE.md → STATUS.md → MEMORY.md → targets/<t>/RESUME.md); that chain is what must be
coherent. Do NOT declare it safe to `/clear` unless every step passes — if something blocks, say
exactly what and stop.

1. **Phase safety.** Read `rig/kernel/.phase`. If it is not `DISARMED`, STOP and tell the human to
   `/disarm` first — a hot phase must never persist across a context clear. Do not proceed until DISARMED.

2. **Commit the rig work.** `git status`. Stage and commit tracked changes + any new rig code
   (`rig/`, `bin/`, `.claude/`, design/docs). Do **NOT** blanket-add `targets/*` — per-engagement
   data/loot stays untracked per the repo rules; instead LIST what you are intentionally leaving
   untracked so it is a conscious choice, not an omission. Clear message, end with the session's
   Co-Authored-By line. Never `--force`, never rewrite history.

3. **Refresh the resume point.** Update `STATUS.md`: bump the `_Last updated_` line and add a dated
   section at the top with (a) what shipped this session + commit hashes, (b) the verified selftest
   state, (c) an explicit **NEXT TASK** naming the exact first commands/files the next session opens.
   If a specific target was in play, update its `targets/<t>/RESUME.md` too. Commit these.

4. **Refresh memory (alt account).** Update the auto-memory `MEMORY.md` index + the relevant memory
   file so always-on recall matches STATUS.md's NEXT TASK. (Memory lives outside the repo; it is not
   covered by the commit — update it explicitly.)

5. **Verify green.** Run `sh rig/kernel/selftest.sh`, `sh bin/smoke-test.sh`, and the selftest of any
   spoke touched this session (e.g. `sh rig/mcp/selftest.sh`). Record the pass/fail tallies in
   STATUS.md. A red selftest is a BLOCKER — report it honestly, do not paper over it.

6. **Prove the clean state.** Final `git status` must show no uncommitted *tracked* changes. Print:
   the HEAD hash, the one-line NEXT TASK, the selftest tallies, and the intentionally-untracked paths.

7. **Verdict.** If 1–6 all pass: state plainly `Checkpoint complete — HEAD <hash>, safe to /clear.`
   Otherwise: state exactly what is blocking and that it is NOT yet safe to clear.

Note: this is a procedure you execute, not a mechanically-enforced gate. For hard enforcement a
`PreCompact` hook could run the same check; offer that if the human wants it belt-and-suspenders.
Off-machine backup (git remote / tar) is separate — mention its absence if there is still no remote.
