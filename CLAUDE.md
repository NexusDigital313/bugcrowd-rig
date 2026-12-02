# Bugcrowd / bug-bounty workspace — playbook (jacob)

Rebuilt 2026-09-16 after the encrypted USB workspace was lost to drive wear. This is the
canonical home for bug-bounty engagement work on this Mac. Reusable *methods* live as Claude
Code skills in `~/.claude/skills/`; per-target work lives here under `targets/`.

## Golden rules (authorization first)
- **Only test assets explicitly in-scope** for a program I'm enrolled in. Check the scope and
  rules of engagement before touching anything. Respect the out-of-scope list.
- **Stop at proof of concept.** No exploitation beyond what's needed to show impact. No data
  exfiltration beyond a marker, no DoS, honor rate limits.
- Prefer non-destructive, responsible-disclosure-aligned techniques. If a technique is risky,
  note it and use the safe demonstration.

## Engagement lifecycle
1. **Scope** — read the program brief + VRT; list in-scope targets/domains/apps; note ROE,
   rate limits, allowed test accounts.
2. **Recon / attack surface** — enumerate assets; for a mobile app, decompile and map the
   manifest.
3. **Discovery** — endpoints, components, parameters.
4. **Testing** — per vuln class, source→sink.
5. **Triage/validate** — reproduce cleanly; capture impact.
6. **Report** — impact-first, exact repro, root cause + fix; one class per report; rank via VRT.

## Program mode: `rig` (preferred)
`bin/rig` runs a hunt as a terminal program: plain code drives, Claude is called through `claude -p`
with no tools for one decision at a time. Same verbs, oracles, ledger and verify gate as below, none of
the hooks. See `rig/app/README.md`. Test: `sh rig/app/selftest.sh`.

## The phase machine (how a hunt actually runs)
Only jacob advances an engagement, by typing slash commands; the model never does:
`/arm <target>` → `/hunt` → `/method <skill>` → `/begin` (RUNNING = green) → `/release` → `/disarm`.
- `rig/kernel/phase-ratchet.py` (UserPromptExpansion hook) is the only writer of `rig/kernel/.phase`
  and the `.active-*` markers. The model must never write them or run the retired shell levers
  (`arm`, `hunt-on`, `hunt-off`, `hunt-start`, `arm-skill`).
- Before `/begin`: local prep only (read, enumerate from local data, seed `targets/<t>/LEDGER-<surface>.tsv`).
  No network, including script files that would reach it (phase-guard reads them).
- At RUNNING the target is touched only through the `mcp__hunt__*` verbs, never raw curl or scripts.
- During any engagement the guards, hook settings, `scope.txt`/`oos.txt`, `events.log`, `rig/mcp/hunt_mcp.py`
  and `rig/verify/prove-*.py` are read-only to the model. To change the rig, `/disarm` first.
- At RUNNING the ledger is written only by the hunt_* verbs. CLOSED-safe needs that row's own probe bundle
  (ran, did not pass); `hunt_block` needs a human-input category. The Stop hook counts probes, not edits.
- The phase file is signed (key in `~/.config/bugcrowd-rig/`, never touched by the model). A forged file
  reads as TAMPERED (all red); `/disarm` resets it. A new session downgrades RUNNING to a resumable ARMED:
  one `/begin` resumes.
- Bash in this project runs in Claude Code's sandbox (`.claude/settings.json`): no escape hatch, network
  limited to package registries plus localhost; anything else prompts. The hunt MCP server and hooks run
  outside it, so hunts are unaffected.
- Design: `rig/DESIGN.md` §4. Tests: `sh rig/kernel/selftest.sh`, `sh rig/mcp/selftest.sh`,
  `sh rig/android/selftest-catalog.sh`.

## Skills (reach for these)
The hunt methods `/method` accepts are the keys of `SURFACE` in `rig/kernel/phaselib.py` (the one list):
android-oversecured-method, api-idor-bola-method, web-xss-hunting, agentic-prompt-injection,
graphql-abuse-method, auth-session-ato-method, ssrf-method. Also: recon-tbhm-method (recon),
bug-hunting-orchestrator (routing), bugcrowd-workspace (RoE + layout), /load-new-target (onboarding).
Sources live in `skills/` and are linked into both accounts by `bin/link-skills.sh`.

## Layout
- `targets/<program>/` — per-engagement notes, scope, findings, PoCs.
- `practice/ovaa/ovaa-src/` — local Oversecured Vulnerable Android App source for drills.

## Backup (so we don't lose it again)
The USB was the single point of failure. Keep this reproducible:
```sh
# back up workspace + personal skills together to a new encrypted volume / repo
tar czf bugcrowd-backup-$(date +%Y%m%d).tgz -C ~ bugcrowd .claude/skills
```
Consider a private git repo (encrypted or private) for `~/.claude/skills` + `~/bugcrowd`
(exclude `targets/*/loot` and anything with live creds).

## Session persistence & hooks (if something "doesn't stick")
Claude Code has no cross-session memory — only files persist. Before trusting that a hook/guard is
wired, read `rig/PERSISTENCE.md`. Key traps: settings.json hook changes apply only to a NEW session
(so same-session "it works" is a false test), and the Stop hook fires only when a hunt is armed.
Restore wiring after any wipe: `sh rig/hooks/install-hooks.sh`; verify in a fresh terminal:
`sh bin/verify-persistence.sh`.
