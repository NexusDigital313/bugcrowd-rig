---
name: graphql-abuse-method
description: Use when hunting a GraphQL API on a web/API target for a bug bounty or authorized pentest (Bugcrowd/HackerOne). Covers the full GraphQL abuse surface — introspection/GraphiQL/suggestion disclosure, BOLA/BFLA and authz bypasses, SQL/OS/stored injection, SSRF, CSRF, batching/alias/recursion DoS, JWT forge, weak-password brute, path traversal — via an introspection-driven enumeration pass and a mechanical per-class oracle. Plugs into the ~/bugcrowd/rig evidence hub: scope-gate in, evidence bundle out. Surface = `graphql` (LEDGER-graphql.tsv).
---

# GraphQL abuse — method (rig surface: `graphql`)

GraphQL's attack surface is unusual in one decisive way: **its artifact is the live schema.** One
introspection query returns the entire type system — every query, mutation, argument, and object
relationship — so recon is mechanical and near-total, not a guessing game. This method turns that into
a full candidate list, then proves each class with a code oracle (never model say-so).

Mapped to the rig phase machine: recon runs at **ARMED prep**, the ledger is seeded with one OPEN row
per class at **METHOD**, and each row is proven through `hunt_probe` (surface `graphql`) at **RUNNING**.

## Phase 0 — Preconditions (ENTRY gate, hard)
1. **Scope.** The GraphQL endpoint (`https://host/graphql`, `/api/graphql`, `/query`, …) must be in
   scope. State **"scope confirmed: <endpoint>"**. Practice (DVGA/local) is self-authorizing.
2. **Surface/ledger.** `/graphql-abuse-method` sets surface `graphql`; seed `targets/<t>/LEDGER-graphql.tsv`.
3. **Actor split.** `[Claude]` recon, candidate build, payload craft, probing, reporting. `[You]` hold
   any auth tokens (A/B identities for BOLA), the OOB listener (SSRF), and an authed browser for the
   manual render classes.

## Phase 1 — Enumerate (recon; the introspection pass)
Run the enumerator against the in-scope endpoint — it scope-gates itself and writes `candidates.json`:
```sh
python3 ~/bugcrowd/rig/graphql/introspect.py <endpoint> --target <name> \
        --scope targets/<name>/scope.txt --oos targets/<name>/oos.txt
```
It derives a candidate per abuse class from the schema: **id-like args → BOLA**, every **mutation → BFLA**,
**url/file/cmd/search args → SSRF/path-traversal/OS-injection/SQLi**, **type cycles → deep recursion**,
plus live-recon probes (field suggestions, stack traces, GraphiQL, array batching, **GET execution → CSRF**)
and the universal DoS/authz-bypass angles seeded as leads so none is forgotten. Then seed the ledger:
```sh
python3 ~/bugcrowd/rig/android/seed-ledger.py --candidates targets/<name>/candidates.json \
        --ledger targets/<name>/LEDGER-graphql.tsv --prefix gql --surface graphql
```
**If introspection is disabled:** recon falls back to **field suggestions** ("Did you mean …") to recover
field names, and to known-schema wordlists. Introspection-off is itself a (weak) hardening signal, not a dead end.

## Phase 2 — Prove, per class (RUNNING; `hunt_probe` surface=graphql)
Each OPEN row is proven by `prove-graphql.py` through `hunt_probe`. Supply `gql_class` and, for the active
classes, a crafted `query`. The oracle renders a **mechanical** verdict; a PASS opens a CANDIDATE for the
§3.4 disprove gate — reflection/disclosure never auto-closes.

| class | gql_class | what you pass | oracle verdict |
|---|---|---|---|
| Introspection | `introspection` | — | `__schema` returned |
| GraphiQL | `graphiql` | — | IDE served at `/graphiql` |
| Field suggestions | `suggestions` | — | "Did you mean" leak |
| Stack trace | `stacktrace` | `query` (malformed) | server traceback in errors |
| Batch / Alias | `batch` / `alias` | — | N ops / K aliases execute in one request |
| **BOLA** | `bola` | `query` for B's object id + `a_header`/`b_header` + `expect_marker` | A reads B's marker across the authz boundary (two-identity diff) |
| **BFLA** | `bfla` | `query` (the mutation) | mutation executes unauthenticated |
| **SQL / OS injection** | `injection` | `query` with payload (+ `expect_marker` for cmd output) | SQL/stacktrace error signature, or command/data marker echoed |
| **SSRF** | `ssrf` | `query` embedding your `oob_marker` host + `listener_log` | OOB listener callback |
| **CSRF** | `csrf` | `query` (the mutation) | op executes over GET/form-encoded, no token |
| Weak-password brute | *(alias-batch a login mutation)* | `query` with K aliased `login(...)` | a success returns within one request |

**Manual / cross-oracle classes** (`GQL-I3/I4/I5` — stored XSS, HTML injection, log injection): inject
via the persisting mutation, then prove the *render* with the **web oracle** (`prove.py` reflection/execution),
or inspect the log by hand. These count toward enumeration coverage, not the pure-code oracle score.

## Phase 3 — Escalate & report
Chain where it pays: introspection → hidden admin mutation → BFLA; BOLA on a paste/object id → bulk data;
SSRF → cloud metadata; alias/batch → 2FA/OTP brute. One class per report, VRT-rated from the bundle.
VRT anchors: BOLA/BFLA/SSRF/SQLi/OS-inj → P1–P2; CSRF state-change / stored XSS → P2–P3; introspection /
GraphiQL / stack traces / verbose suggestions → P4–P5 (info disclosure; strongest chained into authz).

## Coverage & evals
`eval/cases.json` is the **23-class coverage matrix** — the recall meter (every known class must be
surfaced as a candidate). `GQL-C1` (CSRF) was added from an external OWASP cross-check, not DVGA's own
list — a reminder that the recall meter is only as complete as its ground truth.
- **`rig/graphql/selftest-graphql.sh`** (hermetic, 19/0): 23/23 enumeration recall + 9 mechanical oracle
  verdicts against a canned mock. No live host.
- **DVGA** is the live dynamic tier (`references/booting-dvga.md`; gevent pin currently blocks boot here).

## Guardrails (inherited)
RED LIGHT on live targets until scope is confirmed. Stop at PoC — no bulk extraction, no destructive
mutations, honor rate limits (batching/alias/recursion probes are DoS-shaped — use the smallest proof,
never a real flood). Findings require a harness bundle; a candidate must survive the disprove pass.
