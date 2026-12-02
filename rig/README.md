# The hunter rig — system convention

**One rule:** every method skill is a **spoke** between two hard preconditions the rig owns.

- **ENTRY precondition:** `rig/scope-gate/scope.py` must return 0 (`scope confirmed` / `GREEN`) before any active step against a target. `RED` = stop, no exceptions.
- **EXIT precondition:** `rig/verify` must produce an **evidence bundle** (a reproduced result + captured proof) before anything is called a finding or submitted. No bundle → not a finding.

**Why this shape:** validating *toward reproduced evidence* structurally forces scope-correctness, real methodology, and zero hallucinated submissions — a fabricated or out-of-scope "finding" physically cannot produce a genuine artifact. The rig is the hub; methods are spokes; the evidence bundle is the only currency.

## Components
- `scope-gate/scope.py` — entry gate. `python3 rig/scope-gate/scope.py <url> [--scope f] [--oos f]`. Localhost/practice = auto-green; live host with no scope file = RED.
- `verify/verify-web.js` — Playwright headless Chromium; proves web JS **execution** (dialog/beacon) → JSON verdict + screenshot. The thing curl/WebFetch cannot do.
- `verify/prove.py` — **the sandwich**: scope-gate → verify → writes an evidence bundle to `targets/<name>/evidence/<label>-<ts>/`.
- `verify/listener.js` — local callback listener for blind/OOB during practice. Real engagements use *your* Collaborator/xss-hunter URL (you hold it; I embed it).
- `eval/` — score a spoke against known-vulnerable targets; re-run to catch **rot** (tool/library drift, e.g. dalfox v3 CLI change).
- `lib/` — shared helpers.

## Spoke contract (how a method skill plugs in)
1. **Preconditions** — state scope; run `scope-gate`; proceed only on GREEN/confirmed.
2. **Method** — the skill's ordered hunting steps (recon → context/sink detection → payload).
3. **Terminal step** — reproduce via `rig/verify` → evidence bundle (verdict + screenshot/callback). Nothing advances to "finding" without this.
4. **Report** — built from the bundle; VRT priority + impact narrative.

## Actor split (Claude Code reality)
- **[Claude]** recon, `curl` probing, static JS review, payload construction, **headless verify**, report drafting.
- **[You]** interactive authenticated browser, Burp / DOM Invader, and holding the external blind-XSS listener.
- **[New capability]** the `claude-in-chrome` MCP now lets Claude drive a real Chrome tab directly — it can cover part of the interactive/authenticated half that previously had to be [You]. Use it for stateful/auth flows; keep Playwright headless for scripted batch verification and evidence capture.

## Status
- rig: `scope-gate` ✓ (tested), `verify-web` ✓ (13 XSS classes correlated in prior run), `prove.py` ✓.
- spokes: `web-xss-hunting` (first built on the rig), `api-idor-bola-method`, `android-oversecured-method` — now ON-CONTRACT: ENTRY (`scope-gate`) + static enumeration engine (`rig/android/`, seeds the ledger) + EXIT (`verify/prove-android.py` → evidence bundle) + eval (`skills/android-oversecured-method/eval/run-eval-android.py`, OVAA 18/18 static, negative-control + precision guarded).
