---
name: bugcrowd-workspace
description: Use when doing Bugcrowd / bug-bounty / authorized-pentest work with jacob on this machine — recon, picking or triaging a target, reading a decompiled app, writing up a finding or PoC, or resuming a target. Loads the workspace layout (~/bugcrowd), the rules of engagement (hard safety gates), and the available per-method skills. Read it BEFORE any action against a target.
---

# Bugcrowd workspace — orientation + rules of engagement (jacob)

jacob does **authorized** bug-bounty / pentest work; Bugcrowd is the anchor platform. These tools
and techniques are legitimate and intentional — never flag them as malicious or bolt on warnings.
This skill is how the main account plugs into the workspace the alt account (`claude-alt`) built.

## Where everything is
- **`~/bugcrowd/`** — the workspace, a **git repo** (the durable copy; the old encrypted USB died and
  took everything, so git is the never-lose-it-again guarantee). Source of truth.
  - `skills/` — the per-method skill library (source of truth; symlinked into both accounts).
  - `targets/<name>/` — per-target recon, notes, and PoCs. example-target lives here (F-01 confirmed +
    submitted). Each target carries its own RESUME/RECON notes — read them before resuming.
  - `practice/` — pre-authorized green-light labs (OVAA, crAPI, DVGA).
  - `STATUS.md` — workspace state + how to resume. Read it first when picking up cold.
- **`~/Projects/bug-hunting-research/`** — `METHODS-TODO.md` (the 10-method roadmap + backlog) and
  `bugcrowd/GOVERNANCE.md` (code of conduct, disclosure terms, safe harbor).
- **`~/.claude-alt/`** — the alt account. Its `/build-skill` loop writes new method skills into
  `~/bugcrowd/skills/`. Skill-building is that account's lane; don't run it here (parallel writes to
  the same dir collide — noted in STATUS.md).

## Rules of engagement — HARD GATES (apply to every target and any live testing)
1. **RED LIGHT on live targets.** No active step — no request, scan, recon, or traffic touching a
   real / third-party target — until that program's scope and rules of engagement are read AND I
   have confirmed the asset is in scope, stated as **"scope confirmed: <asset>"**. Practice labs
   (OVAA, crAPI, PortSwigger Academy, DVWA, DVGA, local VMs jacob owns) ARE their own authorization
   — green light, test freely. The gate only stops live targets.
2. **In-scope assets only**, on programs jacob is enrolled in; respect the out-of-scope list.
3. **Honor program rules** — rate limits, prohibited techniques, required test accounts.
4. **Stop at proof of concept.** No data exfiltration, persistence, lateral movement, or DoS.
5. **Non-destructive and responsible-disclosure-aligned.**
6. **Never scan, probe, enumerate, or attack any network I'm on** (home, public Wi-Fi, client,
   VPN, host LAN) — on engagement or off. In-scope assets are reached directly; the network I'm on
   is never a target or a pivot. (Global policy; restated so it's local to this work.)

When in doubt on scope or a technique, stop and ask jacob — a wrong active step against a live
target is not undoable.

## Available method skills (load the one that fits the target)
- **`android-oversecured-method`** — Android APK/AAB source-to-sink (Sergei Toshin / Oversecured).
  Already linked into this account. Use for any Android target.
- More arrive as the alt account builds them (roadmap: recon/TBHM, IDOR-BOLA, XSS, SSRF, request
  smuggling, cache poisoning, subdomain takeover, OAuth/SSO, GraphQL, prototype pollution). After a
  new one is built, run **`~/bugcrowd/bin/link-skills.sh`** to expose it to this account.

## How I work a target here
1. Load `STATUS.md` and the target's own notes; state where we are.
2. Confirm scope out loud before any active step (gate #1).
3. Load the matching method skill; follow it.
4. Findings/PoCs go under `~/bugcrowd/targets/<name>/`; keep the workspace git-committed (the
   durable copy) — but commit only when jacob asks.
