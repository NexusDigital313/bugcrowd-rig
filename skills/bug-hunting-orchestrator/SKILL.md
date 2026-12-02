---
name: bug-hunting-orchestrator
description: Use at the START of any bug-bounty / authorized-pentest engagement (Bugcrowd, HackerOne) to orient — map the engagement lifecycle to the right method skill, enforce the scope-gate, and route findings through the evidence rig. Reach for this when picking up a target, deciding which technique to apply, resuming a target, or asking "where do I start / which skill do I use". The index for the ~/bugcrowd hunter system.
---

# Bug-hunting orchestrator — the hunter system index (jacob)

This is the map. The workspace is a **hub-and-spoke system**: a shared **rig** (the hub) and **method skills** (spokes). Every spoke is sandwiched between two hard preconditions the rig owns — **scope-gate in, evidence bundle out** — which is what structurally forces scope-correctness, real methodology, and zero unverified submissions.

Full contract: `~/bugcrowd/rig/README.md`. Workspace orientation + RoE: the `bugcrowd-workspace` skill.

## Start-of-engagement checklist
1. **Resume state** — read `~/bugcrowd/STATUS.md` and `targets/<name>/` notes if the target exists.
2. **Scope** — record in-scope + out-of-scope to `targets/<name>/scope.txt` / `oos.txt`. Read the program RoE (rate limits, test accounts, prohibited techniques, traffic-ID header).
3. **ENTRY gate (hard):** no active step on a live target until
   `python3 ~/bugcrowd/rig/scope-gate/scope.py <url> --scope targets/<name>/scope.txt --oos targets/<name>/oos.txt`
   returns `scope confirmed` / `GREEN`. Practice labs are auto-green.
4. **Pick the spoke** (below), load that skill, follow it.
5. **EXIT gate (hard):** prove every candidate via `~/bugcrowd/rig/verify/prove.py` → evidence bundle in `targets/<name>/evidence/`. No bundle → not a finding.
6. **Report** — impact-first, one class per report, VRT-rated; attach the bundle. Commit the workspace only when jacob asks.

## Engagement lifecycle → which spoke
| Stage | What you do | Skill to load |
|---|---|---|
| Recon / attack surface | enumerate assets, subdomains, endpoints, params | `recon-tbhm-method` *(draft in research-drafts/)* |
| Mobile (Android) target | decompile, source→sink IPC/deeplink/WebView | `android-oversecured-method` ✅ |
| Web — XSS | reflected/stored/DOM/blind, evasion, escalate, verify | `web-xss-hunting` ✅ |
| Web — access control | IDOR/BOLA across objects × roles | *(roadmap — high AI edge)* |
| Web — SSRF / injection / auth / logic / GraphQL / prototype-pollution | per METHODS-TODO | *(roadmap)* |

Roadmap + rationale: `~/Projects/bug-hunting-research/METHODS-TODO.md`. **Where AI has the biggest edge (build/prioritize next):** breadth recon and systematic access-control/IDOR — not more XSS.

## The rig (hub) — one-liners
- `rig/scope-gate/scope.py` — entry gate (in-scope or STOP).
- `rig/verify/verify-web.js` — headless Chromium execution proof → JSON verdict + screenshot.
- `rig/verify/prove.py` — the sandwich (gate → verify → evidence bundle in `targets/<name>/evidence/`).
- `rig/verify/prove-android.py` — the Android EXIT adapter (gate → reproduce on device via adb/companion → bundle).
- `rig/android/enumerate.sh` — Android source→sink engine: parses an APK's manifest+code into a sink-anchored candidate matrix and seeds `LEDGER-android.tsv` (run at Phase 0 of `android-oversecured-method`).
- `rig/verify/listener.js` — local OOB listener for blind practice (real engagements: your Collaborator/xss-hunter URL).
- `rig/eval/run-eval.py` — score a spoke vs known-vulnerable cases; **re-run to catch rot** (tool/library/browser drift).

## Actor split (Claude Code)
`[Claude]` recon, curl probing, static review, payload building, headless verify, reporting.
`[You]` interactive authed Burp/DOM-Invader + hold the external blind listener.
`[claude-in-chrome MCP]` drives a real authed Chrome tab — covers stateful/auth flows Claude couldn't before.

## Adding a new spoke (so the system grows consistently)
1. `skills/<method-name>/SKILL.md` — lead with the ENTRY gate, end with the EXIT gate (`prove.py` → bundle). Put big tables in `references/`.
2. `skills/<method-name>/eval/cases.json` — known-vulnerable cases; wire a practice target under `practice/`.
3. `~/bugcrowd/bin/link-skills.sh` to expose it to the main account.
4. Run `rig/eval/run-eval.py` → GREEN before trusting it.
