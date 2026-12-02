# Hunter Rig — Control Kernel Design

**Status:** draft for review (2026-10-08). Source of truth for the rig redesign. Written to
survive sessions — if it isn't in this file (or in code/hooks it describes), it does not exist.

---

## 0. What this is for (the macro goal)

Turn authorized bug-hunting (Bugcrowd / HackerOne / similar) from an improvised, risky craft
into a **repeatable, safe production line**: run it on target after target, get elite results,
never step outside authorization, and never have to babysit it. Discipline as architecture,
not as the model's good intentions.

## 1. Thesis

The model is at once the **smartest component** and the **least trustworthy witness about its
own work** — it drifts, it hallucinates testing it never did, and it wants to please. So:

> **Maximize the model's intelligence; structurally neutralize its testimony.**
> It proposes; mechanism disposes. Nothing the model *believes* about itself is load-bearing.

The decisive design move: **the model does not hold root.** It is not an operator we fence in
with rules — it is a **reasoner behind glass**, reachable only through a narrow, typed, fully
logged interface it cannot step around. If the model has a raw shell, every gate is a
suggestion. Remove the shell; leave instruments.

### The two bugs this fixes (why the current rig is broken)
- **Out-of-order / self-started hunts.** Today the model arms the target, loads a method, and
  starts the loop whenever it decides — because arming is just shell commands + prose the model
  can run in any order. Fix: a human-ratcheted **phase machine** the model cannot advance.
- **"It was never saved."** Fixes written as *prose* persist as bytes but change no enforced
  behavior, so the next session behaves identically and correctly reports "nothing prevents
  this." And guard scripts exist in **three copies** (repo + two account dirs); you edit/test
  the repo copy ("fresh"), the hooks run a deployed copy ("cached") — perfect when tested, broken
  next session. Fix: **one canonical copy** + **event-sourced state** + **verify in a fresh
  process** as the only accepted proof.

## 2. Principles

1. **Authority inversion.** The most capable party (model) gets the least privilege; the human
   holds every key that escalates consequence.
2. **Mechanism over prose.** Anything that must hold is code that runs outside the model's
   control (hooks, orchestrator, typed verbs) — never an instruction we hope it follows.
3. **The model never drives the loop.** A deterministic orchestrator drives; it *calls* the
   model for bounded, schema-validated sub-tasks and acts only on valid output.
4. **No checkable truth comes from the model.** Every model claim that can be checked is either
   executed-and-captured, judged by a mechanical oracle, or killed by an adversarial pass.
5. **Fail closed, except the dead-man.** Every gate defaults to deny; only the Stop/anti-stop
   dead-man fails *open*, so a kernel bug can never wedge a live session.
6. **Replayable or it didn't happen.** State is a fold over an append-only event log, not
   anything the model "remembers."

## 3. Architecture

### 3.1 Deterministic orchestrator (the spine)
Plain code, not an LLM. Owns the phase DAG, the coverage ledger, the event log, and the human
gates. The model is never "running the session" — the orchestrator is. When it needs
intelligence it invokes the model for **one bounded sub-task** with a strict output schema,
validates the response, and discards anything malformed or out-of-contract instead of acting on
it. This is the root cure for drift: **you don't ask a drift-prone agent to stay on task — you
take its hands off the wheel between probes.** It answers questions; it does not steer.

### 3.2 Capability layer — typed verbs, not a shell (the keystone)
During a hunt the model's *only* tools are a small set of typed, logged, scope-checked verbs
(implemented as an MCP server):

| verb | the model asks | the harness does |
|---|---|---|
| `enumerate(surface)` | "what's the attack surface here" | lists candidates, seeds ledger rows |
| `probe(request)` | "fire this one test" | builds, **scope-checks**, rate-limits, executes, captures output/exit/timestamp |
| `record(row, result)` | "write this outcome" | appends to ledger + event log |
| `block(row, reason)` | "this needs human input" | marks BLOCKED with the exact missing input |
| `propose_finding(cand)` | "this looks real" | opens a finding for the verify pass |

Each verb validates its arguments, enforces scope, **caps request volume (rate limits = a
counter, not a promise)**, **truncates captured responses to a PoC marker (stop-at-PoC and
no-exfil become code, not etiquette)**, and appends an event. Raw `Bash` is permission-denied
and hook-hard-denied in the `RUNNING` phase. The model **cannot** act un-logged, out-of-scope,
destructively, or exfiltrate — not because it was told not to, but because it has no tool that
can. There is nothing to forge because there is no un-mediated capability.

### 3.3 Mechanical execution + oracles (verdicts without the model)
Closing a row requires harness-captured evidence (command, output, exit, timestamp) the model
did not write. The *verdict* is rendered by a per-method **oracle**, in code, wherever one can
exist:
- **IDOR/BOLA** — A's token requests B's object; diff vs. A's own and vs. B's ground truth.
  Vulnerable = a predicate, not an opinion.
- **XSS** — headless browser; did the unique canary callback fire? Boolean, from the rig.
- **IPC / source→sink (Android)** — the dynamic adapter fires the entrypoint and observes the
  sink. Observed or not.

The model's judgment is admitted **only** where no oracle can exist — and there it is never
trusted raw (see 3.4).

### 3.4 Adversarial verification (false-positive killer)
A candidate is not a finding until it survives a **second, independent model pass whose sole job
is to disprove it** — re-run the probe, find the benign explanation, find the auth path that
actually gated it. Run it as a separate subagent that cannot see the first's reasoning. Only
survivors reach the human. Cheapest, largest quality multiplier in the system.

### 3.5 Event-sourced engagement (persistence, resume, safe-harbor)
One append-only log is the source of truth for the whole run: every phase transition, every
probe with its scope decision, every verdict, every human gate. From it, for free:
- **Resume** — rebuild state after any crash/new session (the thing that kept "never saving").
- **Audit / safe-harbor** — a signed record of exactly what was touched and that it was in scope.
- **Replay** — re-run an engagement deterministically.

State is never "what the model remembers." It is a fold over the log.

### 3.6 The enforcement kernel (hooks)
`PreToolUse` / `Stop` hooks + permission `deny` are the law, because they run whether the model
likes it or not. Responsibilities: forbid raw `Bash` and out-of-phase calls; enforce the scope
decision on every host-bound action; hold the session open while actionable ledger rows lack
evidence (anti-stop); fail open on any internal error. **One canonical copy** of every hook,
pointed at by both accounts' `settings.json` directly — **zero deployed copies, no `__pycache__`
drift** — so edit == test == run, every session.

## 4. The phase machine (human ratchet)

A strict DAG. **The model may never advance a phase; only a human slash command writes the next
one.** Each phase grants a permission set; the kernel denies any tool call not in it.

| phase | entered by | model may… | model may NOT… |
|---|---|---|---|
| `DISARMED` | (default) | nothing engagement-specific | touch any target |
| `ARMED` | **`/arm <target>`** | read scope, enumerate, seed ledger, write prep files | fire any probe (RED LIGHT) |
| `HUNT` | **`/hunt`** | ask which method | pick the method itself; probe |
| `METHOD:x` | **`/method <x>`** | load the method spoke, final prep | probe |
| `RUNNING` | **`/begin`** | run the HUNT-LOOP via verbs | advance phase; stop with unproven rows |
| `REPORT` | **`/release`** (separate session) | write VRT reports from bundles | invent findings; release without sign-off |

(A `DRAINED` phase was designed but never entered; it was removed 2026-12-01. A drained ledger simply
releases the Stop hook at `RUNNING`; the human then types `/release`.)

The human keys are consent **and** the injection points for things only the human can supply — a
second test account, a token, an authed browser step, a US-egress IP. The model earns its way
**to** a gate, never **through** it.

## 5. Where creativity vs. determinism lives

Pentesting can't be fully scripted, so the art is partitioning:
- **Creativity is sandboxed to the leaf** — within one bounded probe the model is free to be
  brilliant: hypothesize the vuln, craft the payload, interpret the output.
- **Everything between probes is deterministic rails** — control flow, scope, execution,
  verdicts, state.
- **Tier the models** — cheap model / pure code for orchestration and oracles; the strong model
  only for hard reasoning (source→sink, payload craft, triage) and the adversarial pass.

## 6. Dynamic execution is mandatory (the micro law)

Static reasoning is never a substitute for testing, and never counts as testing.
- **A row closes only with proof of a fired command** — a captured probe or an oracle verdict,
  timestamped after the row opened. "I reasoned it's safe" is uncashable.
- **Drift signature (the reverb trigger):** *ledger moved / session tries to stop with no new
  execution since the last checkpoint.* The kernel detects it from the probe log, blocks, and
  feeds the next concrete probe back in. (With 3.1 in place this is a backstop — the model rarely
  holds the wheel long enough to drift.)
- **No self-stop.** Done = ledger drained *with evidence*, or rows explicitly `BLOCKED` with the
  exact blocker handed to the human.

## 7. Build order (all buildable on stock Claude Code)

1. **MCP capability layer** (§3.2) — the keystone: typed verbs, scope enforcement, capture,
   event log all live here.
2. **Kernel** — `PreToolUse`/`Stop` hooks + permission `deny`; forbid raw `Bash` / out-of-phase
   calls; **one canonical copy** (kills the cache-vs-fresh regression).
3. **Slash commands** — the human ratchet; each thin command flips exactly one phase via the
   orchestrator.
4. **Subagents = isolation** — run the hunt as a subagent with *only* the verbs; run adversarial
   verify as a separate subagent blind to the first.
5. **Method spokes → oracles** — refit the existing spokes (OVAA 18/18, IDOR two-account loop,
   XSS headless proof) as oracles behind `probe`.
6. **`verify.sh` in a fresh process** — the only accepted proof the kernel is installed; no
   same-session green check is ever trusted.

## 8. Residual trust (honest limits)

Removing `Bash` removes the forgery surface; oracles remove most verdict trust; adversarial
verify + human `/release` catch the rest. The one irreducible place trust remains is the model
**interpreting genuinely ambiguous output where no mechanical oracle exists** — and that path is
always double-gated (disproof pass, then human release). Never zero; bounded to exactly the cases
where judgment is unavoidable. Also structural: hooks apply at session start, so verify-in-a-
fresh-process is not optional. And the human slash command is a *consent signal*, not a crypto
lock — the real guarantee is "cannot advance a phase or cash an unproven close," which is enough.

## 9. One-line summary

**Don't fence the operator — remove the operator, and leave a reasoner that can only speak
through instruments you built, on a line only you can advance.**

---

## 10. The rig (schematic)

```
                 ┌──────────────────────────────────────────────┐
                 │        H U M A N   C O N T R O L   D E C K     │
                 │   /arm  ·  /hunt  ·  /method  ·  /begin        │
                 │                              ·  /release       │
                 └───────────────────┬──────────────────────────┘
                   levers (only the human turns the ratchet)
                                     │
      ╔══════════════════════════════╪═══════════════════════════════╗  ← KERNEL
      ║  housing: PreToolUse + Stop hooks + permission DENY  (the law) ║    (hooks:
      ║                              │                                ║     fail
      ║   ┌──────────────────────────▼─────────────────────────────┐ ║     closed,
   E  ║   │  DECK 1   ORCHESTRATOR  (deterministic state machine)   │ ║     dead-man
   V  ║   │  phase DAG · ledger · gates · drives the whole loop     │ ║     fails
   E  ║   └───────────────┬────────────────────────┬───────────────┘ ║     open)
   N  ║        calls one bounded task │             │ validates reply ║
   T  ║   ┌───────────────▼───────────┐            ▼                 ║
      ║   │  DECK 2   MODEL            │   (schema check — discard    ║
   L  ║   │  reasoner BEHIND GLASS     │    anything out-of-contract) ║
   O  ║   │  hypothesize · interpret   │                             ║
   G  ║   └───────────────┬───────────┘                             ║
      ║        speaks ONLY through typed verbs                        ║
   ║  ║   ┌───────────────▼─────────────────────────────────────────┐║
   a  ║   │  DECK 3   CAPABILITY LAYER  (MCP verbs — no raw shell)   │║
   p  ║   │  enumerate · probe · record · block · propose_finding    │║
   p  ║   └───────────────┬─────────────────────────────────────────┘║
   e  ║   ┌───────────────▼─────────────────────────────────────────┐║
   n  ║   │  DECK 4   EXECUTION + ORACLES                            │║
   d  ║   │  fires · captures (cmd/out/exit/ts) · mechanical verdict │║
      ║   └───────────────┬─────────────────────────────────────────┘║
   o  ║   ┌───────────────▼─────────────────────────────────────────┐║
   n  ║   │  DECK 5   ADVERSARIAL VERIFY  (blind disproof subagent)  │║
   l  ║   │  survives? → finding.   fails? → killed.                 │║
   y  ║   └───────────────┬─────────────────────────────────────────┘║
      ╚══════════════════╪════════════════════════════════════════════╝
                   ╔══════▼══════╗
                   ║ SCOPE VALVE ║   in-scope → GREEN   ·   oos → HARD DENY
                   ║   ◉  R/G    ║   (every host-bound action, logged)
                   ╚══════╤══════╝
                  ════════▼════════   PoC marker only · rate-capped · no exfil
                  ░  T A R G E T  ░   (authorized asset)
                  ═════════════════
```

*Read it top-down: the human pulls a lever → the orchestrator (not the model) advances one phase
and drives the loop → it asks the model one bounded question → the model can only answer through
typed verbs → the harness fires, captures, and judges → survivors pass an adversarial disproof →
everything crosses the scope valve to reach the target, and every move is written to the event
log running up the side. Nothing flows unless the human has turned the ratchet to that phase.*

---

## 11. Hardening (post external review, 2026-10-09)

An external model red-teamed this design. Triaged findings and what was done:

**Folded in (enforced now; selftest 38/38):**
- **Edit-tool forge (the real hole).** The guard matched only `Bash`, so the model could `Edit`
  `.phase` / `settings.json` / a guard script directly. phase-guard now also runs under a
  `Write|Edit|MultiEdit|NotebookEdit` matcher: the phase file and `.active-*` markers are never
  model-writable (any phase), and during an engagement (phase ≠ DISARMED) the guard scripts, hook
  settings, and installer are read-only to the model too — while DISARMED they stay editable so the
  rig can be developed.
- **Self-invoke via the Skill tool.** The ratchet (`UserPromptExpansion`) fires only on the human's
  typed command, not on a model Skill-tool call — so the model cannot actually flip the phase that
  way — but to kill the misleading-injection path: `disable-model-invocation: true` on every phase
  command + `permissions.deny` `Skill(arm|hunt|method|begin|release|disarm)`.
- **Hot RUNNING across a boundary.** A `SessionStart` hook downgrades `RUNNING → ARMED` and disarms
  the Stop hook, so a new/resumed/crashed session never inherits green — the human must `/begin`
  again. The guard also grants green **only to the session that armed it** (owner match), so a
  second concurrent session cannot inherit RUNNING.
- **permissions.deny as the hard layer** (hooks fail open on timeout/non-2 exit): markers denied to
  Write/Edit; Skill levers denied. The hook is the smart layer; permissions are the dumb-but-firm one.

**Validated the plan (fold into the MCP layer, §3.2–3.4):** the model authoring its own "captured"
evidence is unfixable while it controls stdout — the typed-verb server must perform and capture the
I/O itself, nonce-stamp it, and have the oracle parse the artifact (never model-supplied/ truncated
text); verbs resolve scope server-side and self-check phase; raw network Bash stays denied; beware
the plugin tool-name prefix `mcp__plugin_<plugin>_<server>__<tool>` when writing matchers.

**Deferred as an operational production profile (not coded — would lock out development):** managed
policy settings with `allowManagedHooksOnly` (so `disableAllHooks` can't be set), and the phase/scope
state at an absolute path **outside the repo**, HMAC-signed or different-uid, so a same-uid model
cannot hand-edit a valid marker. These harden the *hunting* profile; the *dev* profile stays open.
Run hunts under the hardened profile, build the rig under the open one.

**Judged overblown:** a human-typed per-transition nonce (subsumed by the above); "stale phase on
resume" (our enforcement re-reads `.phase` from disk every call, so only the model's displayed belief
can lag, never the gate).

---

## 12. Capability layer built — IDOR vertical slice (2026-10-10)

§3.2–3.4's keystone is now code: `rig/mcp/hunt_mcp.py`, a stdlib-only MCP stdio server (JSON-RPC
2.0, no SDK/pip — Py3.14 PEP-668). Five typed verbs — `hunt_enumerate / hunt_probe / hunt_record /
hunt_block / hunt_propose_finding` — are the model's whole attack surface during `RUNNING` (raw Bash
stays hook/perm-denied). Enforcement is a second independent layer under the kernel hook, all in code:

- **phase gate** — refuse unless `.phase == RUNNING` (resumed/forged-hot session is inert).
- **scope in code** — `hunt_probe` resolves the target's scope files server-side via `scope.py`;
  out-of-scope refused before any request leaves the machine.
- **rate limit** — per-engagement probe counter keyed to the `/begin` ts (`RIG_PROBE_CAP`, default 60).
- **stop-at-PoC / no-exfil** — `prove-idor.py` caps bodies (4000B); the verb returns verdict +
  booleans + bundle path only.
- **oracle verdict** — `hunt_propose_finding` opens a finding only when the harness bundle says
  `pass==true`. The model cannot self-declare what it didn't prove.

IDOR/BOLA is wired end-to-end (oracle = `prove-idor.py`, now `RIG_REPO`-aware). selftest 23/0 drives
the real protocol against a localhost mock — no live host. **Not yet registered** in settings.json
(new-session effect); see `rig/mcp/README.md`.

### 12.1 Surface dispatch — all three oracles wired (2026-10-10)

`hunt_probe` now dispatches on the armed `surface` to one oracle each, via a `PROVE` registry
(env-overridable so tests can stub without a device/Chromium):

| surface | oracle | scope-RED rc | extra |
|---|---|---|---|
| `api` | `prove-idor.py` | 3 | per-identity booleans |
| `web` | `prove.py` | 2 | `hash`→DOM payload |
| `android` | `prove-android.py` | 2 | missing device → rc 3 = `blocked` + blocker (not a finding) |

Per surface the builder validates its own required args and declares its scope-RED (and, for
android, BLOCKED) exit codes, so the three oracles' differing CLIs and rc conventions are reconciled
in one place. **Oracle-verdict normalization:** `prove.py` and `prove-android.py` now also write a
canonical `pass`(bool)+`verdict`(str) into `verdict.json` (additive — the evals key on rc+stdout, not
these keys), so `hunt_propose_finding` reads `pass` identically for every surface — the oracle that
computes the verdict records it, instead of the MCP layer re-deriving it per surface.

Also fixed here: the probe-budget state moved from the server's own dir to `<REPO>/.rig-state/`
(`RIG_REPO`-scoped), closing a latent bug where the counter accumulated across runs under a constant
`begin_ts` and wasn't isolated by a test's throwaway repo. selftest now **36/0** (adds web/android
dispatch, correct surface→oracle routing, the android missing-device BLOCKED path, and an
unknown-surface refusal; web/android run against stub oracles — no device/Chromium).

**Done:** (d) the hook gate over the `mcp__hunt__*` verbs — §12.4 below; (a) register + fresh-session verify — server is live as `mcp__hunt__*`, phase gate fired
for real; (b) surface-dispatch — §12.1 above; (c) the adversarial verify pass — §12.2 below.

### 12.2 Adversarial verify gate — candidate ≠ finding (2026-10-11)

§3.4 is now code, split across the ledger and a disprove-only subagent so neither the oracle nor the
model can shortcut it:

- **A passing probe opens a CANDIDATE, not a finding.** `hunt_propose_finding` now writes status
  `CANDIDATE` (new in `VALID_STATUS`) with the passing bundle as evidence. The oracle gates
  *candidacy*; it no longer closes the row as a finding.
- **`hunt_confirm_finding` is the §3.4 gate** — the only path from CANDIDATE to `CLOSED-finding`,
  and it judges from **artifacts, not claims**. It requires an independent `reproduce_bundle`
  (fresh probe, `pass==true`) and, for `api`/IDOR, a `control_bundle`: a probe of A's OWN object
  with B's marker, which clears **iff** `identities.A_attacker.marker_present == false` (rules out
  the benign echo/re-scope — the #1 IDOR false positive). `survived` is derived from the bundles;
  the model cannot assert it. A refuted candidate is auto-closed `CLOSED-safe` — a false positive
  killed before the human. The gate writes `disprove.json` (checks + refutations) into the bundle
  as an audit trail. api confirm with no control bundle is refused; non-api surfaces clear the
  control slot (reproduce-only — richer per-surface controls are a planned refinement).
- **The disprove-only subagent brief is `rig/verify/DISPROVE.md`** — hostile-by-default, re-derive
  from the candidate bundle's artifacts (never the first pass's prose), run the controls, call the
  gate. The `hunt_propose_finding` result points the loop straight at it.

selftest now **44/0** (adds: a passing bundle opens a CANDIDATE; the survive path with a clean
re-scope control → CLOSED-finding + `disprove.json`; a candidate whose control fails → auto
CLOSED-safe; api confirm refused with no control bundle; a `CONFIRM_FINDING` event on the spine).

### 12.3 Signal channel — dynamic steering, bounded & audited (2026-10-11)

The loop *executes* dynamically (real probes) but *adapts* statically: `hunt_probe` returned only
verdict + per-identity status + marker bools — too thin for the model to see a reflected input, a
verbose error, or a telltale header and steer the next probe. The fix is a structured `signal`
block the oracle emits, built so richer steering never reopens exfiltration.

Not "no-exfil" — that claim was false. The second-model critique put the raw spec at **~61
bits/probe** (a session token leaks in 2–4 probes), with two unbounded breaks: `marker_map`
cardinality and free-text `header_names`/`other_count`. Reframed as a **bounded, audited side
channel, provable for safe-harbor**, under **"signal steers, never proves"**: no signal bit can
reach a report or finding — §3.4 `confirm_finding` judges only from bundles and never reads the
signal block.

- **Step 0 (shipped):** killed the live D5 leak — `verb_probe` shipped `r.stdout[-400:]` back as
  `hint` (plus `[-500:]` `detail` and a `[-300:]` `blocker` fallback), a raw oracle-stdout→model
  channel (~3200 bits/probe; crash parsers echo bodies/PII). All three are now the fixed
  `oracle_note` enum `{ok,scope-refused,blocked,no-bundle,bundle-unreadable}`, derived from
  exit/parse state alone. (2026-12-02: `bad-input` added. The oracles exit with the same code for scope
  RED and for rejected input, so the server checks one bit, whether the oracle printed its FIXED
  scope-gate line, and still returns only the enum.)
- **Step 1 (shipped):** `sanitize_signal()` — the fail-closed keystone. A field **whitelist** (17
  fields: capped `marker_map`, 7 fixed `header_flags`, compare-bools `a_matches_b`/`a_matches_unauth`,
  `status_class`/`content_type`/`reflected_context`/`error_signature` enums, `body_len` → power-of-two
  bucket, `body_len_delta` → sign, `latency_bucket`, `structural_match`, blind-spot bools). It
  re-coerces every enum against its allowlist (off-list → `other`, or **drop** when the enum has no
  `other`), buckets raw numbers, caps `marker_map` to **3** deterministic bools (optionally filtered
  to the markers the model supplied, so keys can't smuggle new strings), and drops the killed
  `header_names`/`other_count` and every unknown field. One chokepoint re-clamps whatever a buggy or
  adversarial oracle emits, so the bound is real, not aspirational. A **bit-budget invariant**
  (`signal_bit_budget() < SIGNAL_BIT_BUDGET=40`) is a CI test: the schema's max cardinality is
  **36.45 bits** (critique's ~38 target; down from the broken 61). Idempotent by construction.
- **Step 2 (shipped):** the channel is wired end to end. `verb_probe` reads the oracle's raw
  `signal` from the bundle and returns **only** `sanitize_signal(raw, allowed_markers=<the marker the
  model supplied>)` — the chokepoint is in the live path, proven by a dirty-oracle boundary test, not
  just the unit battery. The api oracle (`prove-idor.py build_signal`) emits `marker_map` +
  compare-bools (`a_matches_b`/`a_matches_unauth`/`identity_response_equal`) + `status_class` +
  `body_len`/`body_len_delta` + pinned `structural_match`; the web oracle (`prove.py`) emits
  `oob_interaction` (our payload fired) + pass-through `reflected_context`. The engagement-wide
  `marker_budget()` cap (`MARKER_ENGAGEMENT_CAP=20`, keyed to the /begin ts) sits on top of the
  per-probe cap. HUNT-LOOP step 5 now reads `signal` to **append** OPEN rows (adaptation) — it never
  closes a row and no signal bit enters a finding/report.
- **Step 3 (shipped):** `error_signature` (regex classes stacktrace/sql/auth/ratelimit over A's
  body, 5xx status fallback) + `unexpected_fields_present` (A's JSON carries top-level keys B's does
  not — a BOPLA steer) wired into `prove-idor.py build_signal`; `oob_interaction` already live for
  web. `cache_reflected`/`race_success` deferred. This step's unit battery caught + fixed a Step-2
  correctness bug: `build_signal` had `A,B,U = A_attacker,unauth,B_owner` (B/U swapped), so every
  A-vs-B compare ran against unauth; now `A,B,U = A_attacker,B_owner,unauth`.

selftest now **87/0** (Step 3 adds an 11-case `prove-idor` observer battery: the five
`error_signature` classes, `unexpected_fields_present` true/false/non-json, and that `build_signal`'s
codes survive the MCP sanitizer unchanged). Earlier milestones: **76/0**, **65/0** (Step 2 adds: api oracle returns a sanitized signal that doesn't perturb the
verdict; the boundary sanitizes a dirty oracle signal — cap + allowed-marker filter + killed field +
enum coerce + bucket, nothing smuggled through; and the engagement marker-budget unit cases). Earlier
milestone: **65/0** (adds Step 0's planted-PII regression + scope-refused enum, and Step 1's
17-case adversarial battery: 50 markers→cap 3, allowed-marker filter, killed/unknown fields dropped,
raw length→bucket, off-list enum→`other`-or-drop, smuggled header name dropped, non-bool dropped,
no planted secret survives, idempotence, non-dict→`{}`, and the bit-budget invariant).

### 12.4 Hook gate over the verbs — RUNNING + owner (2026-11-15)

The verbs were gated in one place only: `require_running()` inside the server. That check reads
`.phase` but cannot know WHO is calling — an MCP server never sees a session id. So the §11
guarantee "green only for the session that armed it" held for Bash and not for the verbs: a second
session that was already open when the owner typed `/begin` (no SessionStart, so no downgrade) could
call `hunt_probe` on the owner's authorization.

`phase-guard.py` now also runs as `PreToolUse(mcp__hunt__.*)` (Rule 3): a verb call is denied unless
phase is `RUNNING` and the session is the owner. It mirrors the code gate for the phase (every verb,
no exceptions, same as `require_running`) and adds the owner check the server cannot make. The name
match is anchored (`^mcp__(plugin_.+_)?hunt__`), so the plugin-prefixed form is covered and no other
server is touched. Fail-open on internal error like the rest of the guard — the code gate is still
underneath. Kernel selftest **68/0** (adds 12 cases: denied at DISARMED/ARMED/METHOD, owner allowed
and non-owner denied at RUNNING, plugin prefix, two not-gated look-alikes).

### 12.5 Web oracle: reflection recon folded in (2026-11-19)

The web oracle was execution-only — it answered "did the payload fire?" and nothing else, so every
non-firing probe was an ambiguous FAIL (the 2026-11 example-target hunt had to reverse-engineer "not reflected"
vs "reflected-but-encoded" vs "WAF-blocked" from the screenshot). It had the §6 EXIT half of the XSS
method but not the Phase 1-2 reflection half, and at RUNNING the raw recon tools (`gau`/`Gxss`/`kxss`/
`arjun`) are phase-denied, so there was no in-phase recon channel at all (the G1/G2 gap).

`verify-web.js` now, in the SAME Chromium pass, also reads the navigation response: `http_status`, the
7 security-header presence flags (incl. CSP), raw content-type, and — given `--canary <marker>` — whether
the marker reflected, in what context (`html`/`attr`/`js`/`url`), and which of `< > " '` survived literally
next to it (the kxss tell). It checks the raw server body AND the settled DOM, so async/DOM reflection is
caught too. `prove.py` forwards `expect_marker` as the canary and maps these onto the signal slots the
§12.3 schema ALREADY reserved — `status_class`, `header_flags`, `content_type`, `reflected_context` — so
nothing widens the bounded side channel: `sanitize_signal()` re-clamps every field and the bit budget is
unchanged (~38.8 < 40). **Reflection is RECON, never proof:** it enriches the steering signal but never
flips the verdict — only `executed` passes a row, upholding "signal steers, never proves." A WAF 403 now
surfaces as `status_class=4xx` instead of an inferred guess.

New `verify/selftest-web.sh` (15/0; kept separate from mcp/selftest.sh because it needs a real Chromium +
a loopback mock, as the android device tests are separate) covers per-context classification, the 403/
not-reflected disambiguation, the header flags, that execution proof still fires, and that the enriched
signal survives `sanitize_signal()` under budget. The `web-xss-hunting` skill's Phase 1-2 now points at
`hunt_probe`'s signal for recon instead of the phase-denied raw tools.

Also this session: the SessionStart hook no longer downgrades RUNNING on a `source=compact` fire (a
context compaction is the same live session, not a new one, so the hunt stays green across it); `/method`
now requires the method skill be REGISTERED (`$CLAUDE_CONFIG_DIR/skills/<m>/SKILL.md`) so the phase can't
go green on a method whose discipline never loaded; and `hunt_static_read`/`hunt_static_close` add the
no-oracle static-triage disposition path, with `_update_row` hardened so `hunt_record`/`hunt_block` can't
forge or move a gate-held/final row. Suites: kernel 69/0, mcp 108/0, web oracle 15/0.
