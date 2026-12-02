# hunt_mcp — the typed-verb capability layer (DESIGN §3.2–3.4)

The keystone of the rig. During a `RUNNING` hunt the model's attack surface is **not** raw `Bash`
(that's hook- and permission-denied in `RUNNING`) — it is this small set of typed, logged,
scope-checked MCP verbs. The model cannot act un-logged, out-of-scope, destructively, or exfiltrate
**because it has no tool that can**. Enforcement is code here, a second independent layer under the
kernel hook.

Stdlib only — MCP stdio is newline-delimited JSON-RPC 2.0, implemented directly (no SDK, no pip:
Py3.14 is PEP-668 locked and the rig stays wheel-free).

## Verbs
| tool | the model asks | the harness does |
|---|---|---|
| `hunt_enumerate` | "what's actionable here" | lists OPEN/TESTING ledger rows; optional seed (ideas only, no request) |
| `hunt_probe` | "fire this one test" | dispatches on the armed **surface** to that surface's oracle: `api`→`prove-idor.py` (object request as owner B / attacker A / unauth; body-diff; marker verdict + per-identity booleans), `web`→`prove.py` (headless-Chromium XSS execution proof), `android`→`prove-android.py` (reproduce an IPC class on-device via adb or a companion apk). Returns verdict + bundle **path**; a missing device returns `blocked` + the blocker. Never raw bodies. |
| `hunt_record` | "write this outcome" | appends status/note to the ledger + event log |
| `hunt_block` | "needs human input" | marks the row BLOCKED with the exact missing input |
| `hunt_propose_finding` | "this looks real" | opens a **CANDIDATE** (not a finding) **only if** the named harness bundle's verdict is `pass==true` |
| `hunt_confirm_finding` | "it survived the disprove pass" | §3.4 gate: promotes CANDIDATE→finding **only** from artifacts — an independent `reproduce_bundle` + (api) a re-scope `control_bundle`; derives `survived`, auto-closes a refuted candidate `CLOSED-safe` |

## Invariants (enforced in `hunt_mcp.py`, not by etiquette)
- **Phase gate** — every verb refuses unless `rig/kernel/.phase == RUNNING`. A new session downgrades
  a hot `RUNNING → ARMED`, so a resumed/forged-hot session is inert until the human re-`/begin`s.
- **Scope in code** — `hunt_probe` resolves the target's `scope.txt`/`oos.txt` server-side and runs
  them through `scope.py`. The model supplies a url/marker, never the scope decision. Out-of-scope →
  refused **before any request leaves the machine**.
- **Rate limit** — a per-engagement probe counter keyed to the `/begin` timestamp
  (`<REPO>/.rig-state/<target>.probes.json`), capped at `RIG_PROBE_CAP` (default 60). A counter, not
  a promise. REPO-scoped, so `RIG_REPO` isolates it per engagement (and per test run).
- **Stop-at-PoC / no-exfil** — each oracle caps captured bodies/proof; the verb returns only the
  verdict + booleans + bundle path. No response bodies cross back to the model.
- **Oracle verdict** — `hunt_propose_finding` opens a **CANDIDATE** only when the harness-written
  bundle says `pass==true`. The model cannot self-declare what it did not prove.
- **Adversarial verify gate (§3.4)** — `hunt_confirm_finding` is the only path CANDIDATE →
  `CLOSED-finding`. It judges from artifacts: an independent `reproduce_bundle` plus, for api/IDOR,
  a re-scope `control_bundle` (A's own object must lack B's marker). `survived` is derived, not
  asserted; a refuted candidate auto-closes `CLOSED-safe`. The disprove-only subagent brief is
  `rig/verify/DISPROVE.md`.

## Register (takes effect in a NEW session only — settings are read at session start)
Stdio server, run under system `python3`:

```sh
claude mcp add hunt --scope user -- python3 /Users/jacob/bugcrowd/rig/mcp/hunt_mcp.py
# or project-scoped: --scope project (writes .mcp.json in the repo)
```

Equivalent `settings.json` / `.mcp.json` entry:
```json
{ "mcpServers": { "hunt": { "command": "python3",
  "args": ["/Users/jacob/bugcrowd/rig/mcp/hunt_mcp.py"] } } }
```

Verify after restart: the tools appear as `mcp__hunt__hunt_probe` etc. When writing a phase-guard
matcher for them, note the MCP tool-name prefix is `mcp__<server>__<tool>`.

## Test
```sh
sh rig/mcp/selftest.sh    # 44/44 — protocol handshake, all 6 verbs, phase gate, scope refusal,
                          # rate cap, the oracle-backed probe path for ALL THREE surfaces (api vs a
                          # localhost mock; web/android via stub oracles so no device/Chromium is
                          # needed), correct surface→oracle routing, the android missing-device
                          # BLOCKED path, an unknown-surface refusal, a passing bundle opening a
                          # CANDIDATE, and the §3.4 verify gate (survive→finding w/ clean re-scope
                          # control; failed control→auto CLOSED-safe; api confirm refused w/o a
                          # control bundle). No live host touched.
```

## Surface dispatch
`hunt_probe` routes on the armed `surface` to one oracle each (`PROVE` registry, env-overridable):

| surface | oracle | required probe args | scope-RED rc | notes |
|---|---|---|---|---|
| `api` | `prove-idor.py` | `url`, `expect_marker`, `label` | 3 | per-identity booleans in the result |
| `web` | `prove.py` | `url`, `label` | 2 | `hash` for DOM payloads; `expect_marker`→`--expect` |
| `android` | `prove-android.py` | `klass`, `label` + (`poc` \| `companion_apk`) | 2 | missing device → rc 3 = `blocked` + blocker |

Every oracle writes a **canonical** `verdict.json` with `pass` (bool) + `verdict` (str), so
`hunt_propose_finding` stays surface-agnostic — it just reads `pass`. Adding a surface = add a
builder + a `PROVE` entry + its scope-RED/blocked exit codes.

## Hook gate over the verbs (second layer)
`rig/kernel/phase-guard.py` is also registered as `PreToolUse(mcp__hunt__.*)`: a verb call is denied
before it reaches this server unless the phase is `RUNNING` **and** the calling session is the one
that armed it. `require_running()` here cannot check the owner (the server never sees a session id),
so the hook is the only thing stopping a second, already-open session from firing verbs on another
session's hot RUNNING. See DESIGN §12.4.
