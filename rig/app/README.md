# rig — the hunter rig as a program

A terminal program that runs a hunt. Plain code drives; Claude is called for one bounded decision at a
time through `claude -p`, so it bills to your Claude plan, not the API. The model gets **no tools**: no
Bash, no file edits, no MCP. It answers in a fixed JSON shape, and the program runs the answer through
the same verbs the MCP server used (`rig/mcp/hunt_mcp.py`), which enforce scope, the probe cap, the
ledger rules and the verify gate in code.

## Install (Mac)
```sh
ln -s ~/bugcrowd/bin/rig /usr/local/bin/rig   # or anywhere on PATH
rig doctor                                    # checks claude, its flags, the method texts
```

## A hunt
```sh
rig arm <target>                      # targets/<target>/ with scope.txt (and oos.txt)
rig method android-oversecured-method # or any of: rig methods
rig scan                              # android: engine/run.sh + seed the ledger (local only)
rig begin                             # go green and run the loop
rig run                               # resume later (same engagement, same probe budget)
rig release && rig report             # drafts in targets/<t>/reports/, each with a triage pass
rig disarm
```
`rig status`, `rig ledger [--status OPEN]`, `rig log` read state at any time.

## What the loop does
1. Picks the row: a `CANDIDATE` first, else the oldest `OPEN`/`TESTING`.
2. Asks the model one question: probe / close_safe / static_fp / block (plus up to 3 new rows to chase a
   signal). The system prompt holds the method text, scope and probe arguments, and is identical for
   every row, so the prompt cache reuses it.
3. Runs the answer through the verb. Refusals (out of scope, close without a probe, bad input) are fed
   back next turn; two in a row and the row is skipped for this run.
4. A passing probe becomes a `CANDIDATE`. The program then reruns the same probe on its own (independent
   reproduction) and, for api, asks the model only for the re-scope control URL. `hunt_confirm_finding`
   decides survival from the bundles.
5. Per-row cap (`--per-row`, default 4): when spent, the row closes safe if a probe ran and failed,
   otherwise it is blocked for you.

## Limits that protect your plan
- `--max-calls` (default 60) caps model calls per run. `rig status` shows calls, tokens and the
  list-price equivalent (what it would cost on the API; on a plan it counts toward usage limits).
- `ANTHROPIC_API_KEY` is stripped from every model call so it can never switch to API billing.
  `--bare` is never used (it reads only an API key).
- Android: `rig run` stops up front when no adb device is attached instead of spending a call per row.
- `--model` picks the model (default `$RIG_MODEL` or `opus`). `--dry-run` prints the prompts, calls nothing.

## Files
| file | job |
|---|---|
| `cli.py` | commands, phase rules |
| `state.py` | phase file `.rig-state/app.json` (only `rig` writes it) |
| `engine.py` | the hunt verbs as a library |
| `model.py` | `claude -p` wrapper, schema check, budget, call log |
| `prompts.py` | system prompts and answer schemas |
| `loop.py` | the hunt loop and the disprove pass |
| `report.py` | report draft + separate skeptical triage pass |
| `selftest.sh` | end to end against a localhost mock with `stub_model.py` |

Test: `sh rig/app/selftest.sh`.

## Relation to the Claude Code kernel
The program does not use the hooks, the guards (`cmdscan.py`, `phase-guard.py`, `scope-guard.py`,
`ledger-guard.py`), the phase ratchet or the slash commands. They still work for Claude Code sessions and
are untouched. Once the program has run a real engagement, they can be retired.
