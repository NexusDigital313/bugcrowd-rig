# Bug-bounty workflow — onboard → arm → hunt

The engagement pipeline for this machine. Everything below works identically in
**both** Claude accounts (`~/.claude` and `~/.claude-alt`); `arm`, the scope
slots, and the rig are shared under `~/bugcrowd`.

## TL;DR — three commands
```
/load-new-target <name>     # in Claude: paste the brief → it writes the scope + wires everything
arm <name>                  # in the terminal: load that scope for the guard
/hunt                       # in Claude: run the anti-drift hunt loop
```
Two halves on purpose: `/load-new-target` **writes** scope into the slots; `arm`
**loads** them. You never hand-copy hosts into files.

## Stage 1 — onboard (`/load-new-target <name>`)
Paste the Bugcrowd program brief. Claude parses it and writes, under
`~/bugcrowd/targets/<name>/`:
- `scope.txt`  — in-scope hosts (one host or `*.wildcard` per line; `#` comments)
- `oos.txt`    — out-of-scope hosts (hard-deny; carve-outs from wildcards go here)
- `RoE.md`     — required traffic-ID header, test accounts, prohibited classes,
                 reward-shaping caveats, focus areas, rewards
- `PLAN.md`    — integration hub: matched method skills + rig adapters + ledger path
- `LEDGER-<surface>.tsv` — seeded coverage ledger (enumerate-first, rows OPEN)

It also writes `~/bugcrowd/.active-target` (arms the scope-guard immediately) and
appends a dated entry to `STATUS.md`.

## Stage 2 — arm (`arm <name>`)
Selects which target's scope the guard enforces. Live — the scope-guard re-reads
`~/bugcrowd/.active-target` on every command, so switching takes effect with no
restart. Prints the scope context and confirms both guards are wired.
- `arm`         → status + available targets
- `arm off`     → disengage
Active target is resolved: `$BUGCROWD_TARGET` → `.active-target` → cwd under
`targets/<name>/`. `BUGCROWD_STRICT=1` = ask even with no active target.

## Stage 3 — hunt (`/hunt`)
Loads the hunt loop + the matched method spoke, builds/resumes the surface
ledger, arms the ledger-guard (Stop hook), and runs the probe-per-turn loop.
Report LAST, in its own session.

## Guards (PreToolUse, fire on every Bash command)
- **scope-guard** (`~/.claude*/hooks/scope-guard.py`): probe to an out-of-scope
  host → **deny**; probe to a host not in the active scope → **ask**; in-scope /
  localhost / dev-infra / non-probe → silent **allow**. Logs every probe to
  `~/bugcrowd/.scope/guard.log`. Fails open on error.
- **destructive-guard** (`~/.claude*/hooks/guard-destructive.sh`): `rm -rf`,
  wildcard `rm`, `find -delete`, `git clean -f`, `dd`/`mkfs`/`shred` → **ask**;
  single-file `rm` passes.

## Rig (shared, under ~/bugcrowd/rig)
- ENTRY gate: `scope-gate/scope.py` (same matching the guard uses)
- EXIT evidence: `verify/prove.py` (XSS, must execute JS), `verify/prove-idor.py`
  (IDOR/BOLA 2-account cross-access)
- Anti-drift: `hooks/ledger-guard.py` + `hooks/hunt-on|hunt-off`
- Loop doc: `rig/HUNT-LOOP.md`

## Method skills (source of truth: ~/bugcrowd/skills, symlinked into both accounts)
recon-subdomain-enum · web-xss-hunting · api-idor-bola-method · ssrf-hunting ·
auth-session-testing · jwt-security-review · android-oversecured-method ·
bug-hunting-orchestrator (router) · bugcrowd-workspace · hunt

## Maintenance
- Added/edited a rig skill → `~/bugcrowd/bin/link-skills.sh` (resyncs both accounts; safe/idempotent).
- Edited a guard script → resync alt: `cp ~/.claude/hooks/{scope-guard.py,guard-destructive.sh} ~/.claude-alt/hooks/`.
- Verify the whole system → `~/bugcrowd/bin/smoke-test.sh`.

## Safety gates (non-negotiable)
Only test explicitly in-scope assets · stop at proof of concept · no DoS · honor
rate limits · hit real user PII → stop, report, purge. `/load-new-target` writes
config only; live testing still requires program enrollment + RoE compliance.
