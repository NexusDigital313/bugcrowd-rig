# HUNT-LOOP — the repeatable operating behavior for a hunt session (jacob)

This is the loop the `hunt` skill runs, and the discipline the `ledger-guard` Stop hook
enforces. It exists because drift is a **context-decay** problem, not a knowledge problem:
instructions read at turn 1 lose their pull by turn 80. So the anti-drift lives in three
places that *don't* decay — an on-disk ledger (state), a Stop hook (mechanical re-injection),
and small sessions (one surface, report last) — not in the model's memory.

## THE ONE LAW
**Progress = one executed probe against the target with a captured result, written to the
ledger.** Reading a file, summarizing, or describing what you *would* test is NOT progress and
does not count as a turn's work. The `ledger-guard` hook will refuse to end the session while
the active ledger has OPEN/TESTING rows.

## Session shape (this is why drift was brutal "after the first bug")
- **ONE surface per session.** API *or* Web v2 *or* the extension — never the whole program in
  one context window. A session small enough to finish before the context rots.
- **Report LAST, in its own session.** Writing a VRT report mid-hunt flips the model from
  tool-using mode into prose mode and it doesn't come back — that is the doing→reading trigger.
  A finding gets ONE terse ledger line + an evidence bundle now; the full report is a separate
  session against the bundles.
- **The first finding is a row, not a finish line.** Log it, keep draining the ledger.

## The ledger (source of truth) — `targets/<name>/LEDGER-<surface>.tsv`
Tab-separated, columns:
```
id  surface  target  technique  actor  status  result  evidence
```
- `status` ∈ `OPEN` (actionable, untested) · `TESTING` · `BLOCKED` (waiting on external input) ·
  `CANDIDATE` (passing probe, awaiting the §3.4 disprove pass) · `CLOSED-safe` · `CLOSED-finding`.
  A `CANDIDATE` still holds the session — it is unfinished until `hunt_confirm_finding` resolves it.
- **Enumerate first, seed every candidate as OPEN before probing any.** A mapped-but-untested
  path is an OPEN task, never a closed one. Recon that discovers new endpoints/params ADDS rows.
- Only `OPEN`/`TESTING` hold the session. `BLOCKED` rows release it — so when you need a second
  account / token / authed browser step / US-IP egress you can't get, mark the row `BLOCKED`
  with the exact blocker and move on; the session can then pause for jacob.

## The loop (repeat until zero OPEN/TESTING rows)
1. Pick the **oldest OPEN** row.
2. Scope-gate the asset if not already GREEN this session:
   `python3 ~/bugcrowd/rig/scope-gate/scope.py <url> --scope targets/<name>/scope.txt --oos targets/<name>/oos.txt`
3. Execute **one real probe** — a tool call that touches the target, or an explicit handoff to
   `[You]` / `claude-in-chrome` for an authed/stateful step you can't do headless.
4. Write the result into the row. Candidate finding → EXIT gate: `prove-idor.py` / `prove.py`
   → evidence bundle in `targets/<name>/evidence/`. No bundle → not a finding (`CLOSED-safe`).
5. **Adapt from `signal`** (the probe's bounded steering block — enums/buckets/bools, never bodies).
   A telltale (`reflected_context` ≠ none, `error_signature` ≠ none, `structural_match` true,
   `a_matches_unauth` true, `oob_interaction` true…) may make you **APPEND a new OPEN row** to chase
   it — that is the whole point of the channel. Two hard limits: **signal only ADDS OPEN rows, it
   never closes one** (a row still closes only via the oracle + §3.4 gate), and **no signal bit may
   enter a finding or report** — it steers the next probe, it is never evidence.
6. Back to step 1. Do not stop to write prose between rows.

## Hard bans (these ARE the drift — refuse them in yourself)
- ✗ "I would test / one could test / this is likely vulnerable" — TEST IT NOW, or mark BLOCKED.
- ✗ Declaring a surface/sweep "complete" while it has OPEN rows.
- ✗ Anchoring on the first finding.
- ✗ Retreating to reading when blocked → instead ESCALATE: climb the bypass ladder, ask jacob
  for the account/token/second session, or drive claude-in-chrome. Never swap an action you got
  stuck on for a passive read.
- ✗ Capping enumeration BREADTH. Cap PoC VOLUME (≤5–10 records, non-destructive, stop at PoC).

## Self-audit (every ~8 cycles, and any time you notice you're summarizing)
Print the ledger tally (OPEN / TESTING / BLOCKED / CLOSED). Name the next OPEN row and act.

## example-target RoE (non-negotiable — mirror of the program brief)
- **US IP only** (self-provisioned proxy/VPN); non-US traffic is blocked on critical/rate-limited
  routes. **Accounts:** self-register `@bugcrowdninja.com` + a grocery-chain rewards account.
  SMS auth on; VoIP numbers may be blocked.
- **Non-destructive, stop at PoC.** No DoS/high-rate, no counterfeit/double receipts, no testing
  of grocery sites.
- **Out of scope:** rate-limiting reports, subdomain takeover, DMARC/spoofing, source obfuscation;
  `investors/ir/trust/legal/*dev/sampling.example-target.com`.
- **Informational unless chained:** Web v2 access-token exposure / scraping / 3rd-party data flow;
  mobile access-token/pubkey exposure + 3rd-party data flow. Chain them or don't submit them.

## Done
Every row `CLOSED-*` or `BLOCKED`; every finding has an evidence bundle; every BLOCKED row lists
what jacob must provide. A summary with OPEN rows remaining is NOT done. Run `rig/hooks/hunt-off`
to end the hunt session; write reports next session.
