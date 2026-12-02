# Persistence & hooks — how this rig survives sessions (read me)

Claude Code has **no memory between sessions.** What persists is **files on disk** — nothing a model
"remembers." Any assistant saying "it's committed to memory / baked in, I'll remember next time" is
wrong unless it wrote a file. This note exists because that lie cost real sessions.

## What actually persists
- **Files on disk** = the real persistence (the rig, scripts, ledgers, this repo).
- **CLAUDE.md** (this repo's + ~/.claude*/) = loaded into every session — the handoff.
- **STATUS.md** = per-session log; **targets/<t>/RESUME.md + LEDGER-*.tsv** = per-target resume state.
- **~/.claude-alt memory/** (+ MEMORY.md) = alt-account always-on recall (per-account, not in this repo).
- A **git commit** is a history snapshot (rollback); a **git push** is an off-machine backup. Neither
  is required for the rig to work next session — the disk already is the persistence. Push only
  protects against disk loss (the USB-failure that started this workspace).

## The two mechanics that cost sessions (don't relearn them the hard way)
1. **settings.json hook changes take effect only in a NEW session**, never the running one — the hook
   list is read at session start. So "run this and it works now" tested in the same session is a
   FALSE test. Verify in a fresh terminal (see below), not in the session that made the change.
2. **The Stop hook (ledger-guard) only fires when a hunt is ARMED** (marker `rig/hooks/.active-hunt`
   written by the kernel at `/begin`). No marker = silent no-op by design. Testing it unarmed looks "broken."

## The durability gap this closes
The hook wiring lives in `~/.claude*/settings.json` and the guard scripts in `~/.claude*/hooks/` —
**outside this repo**, so a commit/push does NOT back them up. Fix: the canonical scripts now live in
`rig/hooks/` and `rig/hooks/install-hooks.sh` restores the whole wiring (both accounts) from the repo
after any wipe/new machine. One command, idempotent, backs up settings first.

## Restore + verify (the only true test is a fresh process)
```sh
sh ~/bugcrowd/rig/hooks/install-hooks.sh     # redeploy guards + Stop-hook registration (both accounts)
# then, in a FRESH terminal/session:
sh ~/bugcrowd/bin/verify-persistence.sh      # registration + scripts + smoke-test 16/16 + ledger-guard block/release
```
Full-live proof of the Stop hook = in a fresh session, type `/arm` → `/hunt` → `/method` → `/begin` on a
target whose ledger has an OPEN row, then try to end it — it must refuse. (The old `hunt-on` lever is retired.) That is the test a same-session check can never give you.
