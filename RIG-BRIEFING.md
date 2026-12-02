# Hunter Rig — full-system briefing (for external model review)

_Snapshot: 2026-10-11, HEAD `547d08040`. This is a self-contained description of a bug-bounty
automation rig built on stock Claude Code. It is written for a second model to review/critique —
you previously critiqued the signal-channel spec; this is the whole system around it. Everything
below is authorized, defensive-aligned security tooling for programs the operator is enrolled in
(Bugcrowd anchor). Please read adversarially and flag weak assumptions._

---

## 0. The macro goal

Turn a general model into a disciplined, *safe-by-construction* bug hunter that: stays in scope,
stops at proof-of-concept, never exfiltrates, is fully auditable for safe-harbor, and — critically —
**hunts dynamically** (adapts each probe from the last probe's result) instead of reasoning from
priors and declaring things "likely vulnerable."

### The two failure modes it exists to fix
1. **Drift** — after the first finding the model summarizes, hand-waves ("one could test…"), and
   declares surfaces "complete" while untested paths remain.
2. **Unsafe autonomy** — a free-roaming agent with a shell can touch out-of-scope hosts, exfiltrate,
   or act un-logged. Telling it not to is not a control.

The design answer to both: **the model's creativity is kept, but its *authority* is removed.** It
cannot act except through a small set of typed, logged, scope-checked verbs, and it cannot advance
the engagement's phase — a human does that.

---

## 1. Architecture (DESIGN.md §3)

Six layers. The first two are the load-bearing ones.

### 1.1 Human phase ratchet — the consent kernel (§3.1, §4)
A deterministic state machine in `rig/kernel/` (`phase-ratchet.py`, `phaselib.py`, `phase-guard.py`,
`phase-session-start.py`). Phases: `DISARMED → ARMED(target) → METHOD(surface) → RUNNING`. Only the
**human** advances it, via slash commands (`/arm <t>`, `/hunt`, `/method <m>`, `/begin`). The live
phase lives in `rig/kernel/.phase` (JSON).

Hard rule: **a new session downgrades a hot `RUNNING` to `ARMED`.** A resumed or forged-hot session
cannot keep acting — the human must re-`/begin`. (Enforced at `SessionStart`; you can see it in this
very session's banner: `phase=DISARMED. A new session never resumes a hot RUNNING authorization.`)

### 1.2 MCP capability layer — typed verbs, not a shell (§3.2, the keystone)
`rig/mcp/hunt_mcp.py` (859 LOC, stdlib-only MCP stdio server — JSON-RPC 2.0, no SDK/pip, dodges the
Py3.14 PEP-668 wheel caveat). During `RUNNING` the model's **entire** action surface is six verbs:

| verb | what it does |
|---|---|
| `hunt_enumerate(surface)` | returns the actionable ledger rows (OPEN/TESTING) |
| `hunt_probe(request)` | the harness performs + captures ONE scope-checked test |
| `hunt_record(row,status,note)` | append outcome to ledger + event log |
| `hunt_block(row,reason)` | mark a row BLOCKED with the exact missing input |
| `hunt_propose_finding(row,bundle)` | open a CANDIDATE — only if a harness bundle says pass==true |
| `hunt_confirm_finding(...)` | CANDIDATE → finding, only if it survives the §3.4 disprove pass |

Enforcement is **in code**, as a second layer under the kernel hook, so the guarantees hold even if
the model is adversarial:
- **phase gate** — every verb refuses unless `.phase == RUNNING`.
- **scope in code** — `hunt_probe` resolves the target's `scope.txt`/`oos.txt` server-side through
  `scope-gate/scope.py`; the model supplies a URL/marker, never the scope decision.
- **rate limit** — per-engagement probe counter, keyed to the `/begin` timestamp (resets each hunt).
- **stop-at-PoC / no-exfil** — a probe returns the oracle verdict + per-identity status/marker
  booleans + the bundle PATH. **Never raw bodies.** (This is where the signal channel lives — §4.)
- **oracle-gated findings** — `hunt_propose_finding` admits a candidate only when the harness bundle
  it names has `pass==true`. The model cannot self-declare a finding.

Raw Bash is hook- and permission-denied during RUNNING, so the model *has no tool* to act outside
these verbs. "It has no tool that can" is the whole thesis — not "it was told not to."

### 1.3 Mechanical execution + oracles (§3.3)
The verdict never comes from the model. Each surface has a scope-gated EXIT adapter in `rig/verify/`
that performs the test, captures I/O, and writes an evidence **bundle** with a canonical
`pass`(bool)+`verdict`(str) `verdict.json`:
- **api / IDOR-BOLA** → `prove-idor.py` (235 LOC): issues the same object request as owner B,
  attacker A, and unauthenticated; marker-based verdict (BROKEN-AUTH / CONFIRMED BOLA / NOT-CONFIRMED).
- **web / XSS** → `prove.py` (83 LOC) → headless execution via `verify-web.js` (dialog-fire proof).
- **android / IPC** → `prove-android.py` (175 LOC): adb `am`/`content` or a companion attacker-APK;
  proof from logcat + an adb-pulled leaked file + an OOB callback into `listener.js`.

`hunt_probe` dispatches on the armed surface via a `PROVE` registry (env-overridable for tests), so
one code path reconciles three oracles' differing CLIs and exit-code conventions (scope-RED=2,
android-BLOCKED=3).

### 1.4 Adversarial verification — the false-positive killer (§3.4, §12.2)
A passing probe opens a **CANDIDATE, not a finding.** The only path to `CLOSED-finding` is
`hunt_confirm_finding`, which judges from **artifacts, not claims**: it requires an independent
`reproduce_bundle` (fresh passing probe) and, for IDOR, a `control_bundle` — a probe of A's OWN
object with B's marker, which clears *iff* A does **not** see B's marker (rules out the benign
echo / re-scope, the #1 IDOR false positive). A refuted candidate auto-closes `CLOSED-safe`. The gate
writes `disprove.json` into the bundle as an audit trail. The disprove pass runs from a hostile-by-
default subagent brief (`rig/verify/DISPROVE.md`) that re-derives from artifacts, never the first
pass's prose.

### 1.5 Event-sourced persistence (§3.5) + enforcement hooks (§3.6)
Every verb appends to a per-target `events.log` (append-only spine: audit, resume, safe-harbor). The
ledger (`targets/<t>/LEDGER-<surface>.tsv`) is the source of truth; rows are OPEN/TESTING/BLOCKED/
CANDIDATE/CLOSED-safe/CLOSED-finding. Hooks in `rig/hooks/`: a **PreToolUse phase-guard** (hard DENY
on any target-touching call outside RUNNING — proven to fire on a probe before `/begin`), a **Stop
hook ledger-guard** (refuses to stop while rows are OPEN — directly attacks the drift failure mode),
and an **edit-tool forge guard** (blocks cross-session kernel edits). Installed via
`rig/hooks/install-hooks.sh`; note settings.json hook changes only apply to a NEW session (documented
trap in `rig/PERSISTENCE.md`).

---

## 2. The HUNT-LOOP (the micro law, §6)

`rig/HUNT-LOOP.md`. Repeat until zero OPEN/TESTING rows:
1. pick the oldest OPEN row → 2. scope-gate the asset → 3. execute ONE real probe → 4. write the
result; candidate → EXIT gate → bundle → 5. **adapt from the probe's `signal` block (may APPEND new
OPEN rows; never closes one)** → 6. back to 1. "Progress = one executed probe with a captured result
written to the ledger." No prose between rows.

---

## 3. The signal channel — dynamic steering, bounded & audited (§12.3) — NEWEST WORK

**Problem.** Execution was already dynamic (real probes) but *adaptation* was static: `hunt_probe`
returned only verdict + per-identity status + marker bools — too thin for the model to see a
reflected input / verbose error / telltale header and steer the next probe. The fix is a structured
`signal` block the oracle emits.

**Threat framing (your earlier critique drove this).** We dropped the false "no-exfil" claim. The
raw spec was **~61 bits/probe** — a session token leaks in 2–4 probes (the two unbounded breaks were
`marker_map` cardinality and free-text `header_names`/`other_count`). Reframed as a **bounded,
audited side channel, provable for safe-harbor**, under the doctrine **"signal steers, never proves":**
no signal bit may reach a report or finding — §3.4 confirm judges only from bundles and never reads
the signal block.

**What shipped (4 commits, test-first):**
- **Step 0** — killed a live leak: `verb_probe` had shipped `r.stdout[-400:]` back as `hint` (crash
  parsers echo bodies/PII, ~3200 bits/probe). Replaced with a fixed `oracle_note` enum
  `{ok,scope-refused,blocked,no-bundle,bundle-unreadable}` derived from exit/parse state alone.
- **Step 1** — `sanitize_signal()`, the fail-closed keystone: a 17-field whitelist, every enum
  re-coerced against its allowlist (off-list → `other`, or DROP when the enum has no `other`), raw
  numbers bucketed (`body_len`→power-of-two, delta→sign), `marker_map` capped to **3** deterministic
  bools and filterable to the markers the model itself supplied (so keys can't smuggle strings), the
  killed fields + every unknown field dropped. **`signal_bit_budget()` is a CI invariant: the
  schema's max cardinality is 36.45 bits < `SIGNAL_BIT_BUDGET=40`** (your ~38 target; down from 61).
  Idempotent by construction.
- **Step 2** — wired end to end: oracles emit a RAW signal into the bundle; `verb_probe` returns
  **only** `sanitize_signal(raw, allowed_markers={expect_marker})` — the chokepoint is in the live
  path, proven by a dirty-oracle boundary test. A second, engagement-wide `marker_budget()` cap
  (`MARKER_ENGAGEMENT_CAP=20`, /begin-ts keyed) sits on top of the per-probe cap.
- **Step 3** — `error_signature` (regex classes stacktrace/sql/auth/ratelimit + 5xx fallback) +
  `unexpected_fields_present` (A's JSON carries keys B's doesn't — a BOPLA steer). This step's unit
  battery also caught + fixed a Step-2 correctness bug (identity bindings B/U were swapped, so A-vs-B
  compares ran against unauth).

**The field schema (all enum/bucket/bool — that is what keeps bits from becoming evidence):**
`marker_map`(≤3 bools), 7 fixed `header_flags`, `status_class`, compare-bools
`a_matches_b`/`a_matches_unauth`/`identity_response_equal`, `body_len`(pow2 bucket),
`body_len_delta`(sign), `latency_bucket`, `content_type`, `reflected_context`, `redirect`,
`structural_match`(pinned A-vs-B), `oracle_note`, `oob_interaction`, `unexpected_fields_present`,
`error_signature`. Deferred: `cache_reflected`, `race_success`.

---

## 4. The Android spoke (the "Toshin method") — static→dynamic, with evals

The marquee method: Sergei Toshin / Oversecured systematic **source→sink** vuln hunting across the
Android IPC attack surface (deeplinks, exported components, content providers, WebView, IPC objects,
dynamic code loading). On the rig contract since 2026-10-07.

- **Static engine** `rig/android/`: `surface-map.py`(208) → `sink-scan.py`(244, regex core +
  semgrep/mobsfscan, app-package-scoped) → `correlate.py`(171, sink-anchored, confidence-scored) →
  `seed-ledger.py`; `enumerate.sh` runs all four. `preflight.py` flags React-Native/Flutter/Hermes
  blindness.
- **Dynamic EXIT**: `prove-android.py` (adb am/content or companion APK → evidence bundle);
  companion-app scaffold under `rig/android/companion/`.
- **Evals (measured, not claimed-by-vibes)**: OVAA **18/18 static + 3/3 live dynamic** (bug-1 marked
  interactive, never faked); generalized cold to InsecureBankv2 (real bugs, library noise filtered);
  robustness stress 10/10. Toolchain stood up: rooted AVD (Android14 arm64), SDK, JDK21, gradle,
  frida, semgrep, mobsfscan.

**Honest limit:** `correlate` is a high-recall net, not a dataflow prover — the model is the
discovery/judgment layer. So "18/18" is detection recall on a labeled app, not a false-positive
guarantee on an arbitrary target.

---

## 5. Verification state (this snapshot)

| suite | result | covers |
|---|---|---|
| `rig/mcp/selftest.sh` | **87 / 0** | all six verbs over real MCP stdio; phase gate, scope, rate cap, §3.4 gate, signal channel (steps 0–3) |
| `rig/kernel/selftest.sh` | **42 / 0** | phase ratchet, phase-guard DENY, session downgrade, forge guard |
| `bin/smoke-test.sh` | **12 / 0** | end-to-end incl. android engine robustness 10/10 |
| android evals | **OVAA 18/18 + 3/3 live** | static recall + live reproduction |

Residual trust (§8, stated honestly): the model is still the *discovery* layer (what to probe); the
rig constrains *authority and verdicts*, not imagination. `preflight`/`correlate` are heuristic;
semgrep registry rules need network (regex core + mobsfscan are offline). No off-machine backup yet
(local tar only; no git remote) — single-point-of-failure risk on the working copy.

---

## 6. Where it's going next (open design question — critique welcome)

**Bring the Android spoke onto the signal channel.** Today api/web steer dynamically; android emits
no `signal`, so android probes return `signal:null`. Since Toshin's method IS source→sink, the signal
channel is what lets each on-device probe's observation steer the next probe toward the next sink —
the highest-leverage android upgrade. `prove-android.py` already *captures* everything needed (logcat,
launch output, content-query output, pulled files, `marker_found`), so it's derive-from-existing, not
new device logic.

**The decision we want a second opinion on:** adding android fields (`component_launched`,
`provider_rows` cardinality bucket, `file_access`, maybe `intent_redirect`) to the **single shared**
`SIGNAL_FIELDS` schema raises the *global* `signal_bit_budget()` past 40 (~41.5). Two options:
(a) raise `SIGNAL_BIT_BUDGET` deliberately (simple, but the bound is then looser for every surface),
or (b) move to a **per-surface budget** (tighter/more honest, more code). Which is the right call,
and are the proposed android fields the right enum/bool shapes to keep them from becoming an
exfiltration channel on a rooted device where the oracle sees everything?
