---
name: api-idor-bola-method
description: Use when hunting access-control / IDOR / BOLA / broken-authorization bugs on a web or API target for a bug bounty or authorized pentest (Bugcrowd/HackerOne). Covers horizontal & vertical IDOR, BOLA (OWASP API1), BFLA (API5), BOPLA/mass-assignment (API3), the two-account / three-identity testing loop, identifier-format handling (sequential / UUID / encoded / hash), HTTP-level authorization bypasses, blind-IDOR confirmation, GraphQL BOLA, chaining to account takeover, and a VRT-rated report. Plugs into the ~/bugcrowd/rig (scope-gate in, evidence bundle out via prove-idor.py). Reach for it on any API-shaped target, any "can user A reach user B's object?" question, or an invited access-control focus (e.g. "anonymous re-owning").
---

# API / IDOR–BOLA hunting (jacob) — a spoke on the ~/bugcrowd/rig

Access control = the app authenticates *who you are* but forgets to check *whether you may touch THIS object / call THIS function*. Send a request for someone else's object with your own session; if it comes back, that's the bug. This skill is the repeatable method, gated by the rig: **scope-gate before any active step, evidence bundle before any finding.**

> **Reality check:** BOLA is OWASP API risk #1 and ~40% of API attacks — the single highest-ROI class for API targets, and the one where a disciplined two-account loop beats improvisation most. Your edge is (1) breadth of mapped object references, (2) obtaining opaque IDs by *leak* not brute, (3) escalation/chaining to real impact, and (4) never submitting an unreproduced or self-only "IDOR". Restraint = reputation.

---

## Phase 0 — Preconditions (ENTRY gate, hard)

1. **Scope.** Live target ⇒ green gate before any request:
   ```sh
   python3 ~/bugcrowd/rig/scope-gate/scope.py <url> --scope targets/<name>/scope.txt --oos targets/<name>/oos.txt
   ```
   Proceed only on `scope confirmed:` / `GREEN`. `RED` = stop. Practice labs (`~/bugcrowd/practice/*` incl. crAPI, localhost) are auto-green — test freely.
2. **RoE.** Rate limits, prohibited techniques, and the **traffic-ID header** (e.g. Skyscanner `Skyscanner-Security: Bugcrowd`, eToro `X-Bug-Bounty:<user>`) on every request. **You need TWO test accounts** (A=attacker, B=victim) — provided or self-registered per RoE. Cross-tenant tests need one account in each tenant.
3. **Actor split.** `[Claude]` recon, curl/script probing, static JS review, `prove-idor.py` verification, reporting. `[You]` hold the interactive Burp+Autorize session and the second authenticated login. `[claude-in-chrome MCP]` can drive a second authed Chrome tab for stateful flows.

---

## Phase 1 — Recon: map the object references (you can't swap an ID you can't see)

Build a queue of `(endpoint, method, id-param, id-format)` tuples:
```sh
katana -silent -u https://<target> -jc -d 3 -H '<traffic-id-hdr>' | tee endpoints.txt   # crawl + JS
gau <target> | grep -Ei '/[0-9a-f-]{6,}|[?&](id|uid|pid|user|account|order|report)='       # historical id-bearing URLs
arjun -u "https://<target>/api/<path>" -H '<traffic-id-hdr>'                               # hidden id params
# JS source maps: append .map to bundles; jsluice extracts endpoints from minified JS
cat app.js | jsluice endpoints
```
- Also check `/swagger`, `/openapi.json`, `/api-docs`, `/graphql`, `/graphiql`.
- **Mobile target?** `apktool`/`jadx` expose endpoints the web client dropped (→ `android-oversecured-method`).
- IDs hide in **responses**, headers (`X-User-Id`), cookies, and POST/JSON bodies — not just query params.

---

## Phase 2 — THE core loop: two accounts, three identities ⭐

This is the method. Every credible source converges here.
1. Register/collect **A** and **B** with **distinguishable data** (different name/email/order).
2. As **B**, exercise every feature; **capture every request and note every ID** B legitimately sees.
3. Replay B's object requests **under A's session** (Burp Match&Replace swaps the token/cookie).
4. Test **three identities per endpoint**: as **B (owner)**, as **A (attacker)**, and **unauthenticated**. Automate with **Autorize** (Burp) or **authorize/authmatrix** (Caido); **Auth Analyzer** for parallel sessions.
5. **VERDICT = response CONTENT, not status or size.** A `200` returning *B's* data under A's token = BOLA. A `200` returning *A's own* data (server silently re-scoped to A) = **false positive** — body-diff every time.

---

## Phase 3 — Identifier format → predictability (decision point)

Opaque IDs do **not** mean safe — they change how you *get* the ID (full table in `reference.md` §1):

| Format | Move |
|---|---|
| Sequential int (`1042`) | Enumerate — **capped** (≤5–10, prove pattern, stop) |
| Encoded (`base64`/hex of an int) | Decode → enumerate → re-encode |
| UUIDv4 / random / opaque | **LEAK-HUNT** — find the second endpoint that discloses another user's ID (search feed, listing, export, referrer, error, notification). Direct guessing fails; that's expected — go find the leak, don't quit. |
| UUIDv1 / Mongo ObjectID | ⚠ situational time-structured tricks (`reference.md` §1); usually still leak-hunt |

*Canonical example (crAPI Ch.1):* the opaque vehicle GUID for `GET /identity/api/v2/vehicle/<guid>/location` leaks from `GET /community/api/v2/community/posts/recent`.

---

## Phase 4 — Bypass ladder (when the naive swap returns 403)

Work through these before concluding "not vulnerable" (full set in `reference.md` §2):
- **Verb tamper:** `GET`→`POST`/`PUT`/`PATCH`/`DELETE` (authz often only on GET).
- **Path tricks:** trailing `/`, `//`, `%2F`, `%00`, `.json`, case, matrix params.
- **Param pollution:** `?id=SELF&id=<B>` · `{"user_id":[<B>]}` (array) · `{"user_id":"<B>"}` (string/int confusion).
- **Location mismatch (2nd-order):** authz reads the path id, handler acts on a body id → `POST /users/SELF/update {"user_id":<B>,...}`.
- **Content-type swap:** `json`→`xml`→`x-www-form-urlencoded`.
- **Header override:** `X-Original-URL`, `X-Forwarded-For: 127.0.0.1`, custom `X-User-Id`.
- **Sentinels:** `-1`, `0`, `me`, `self`, `*`, empty, non-existent.
- **BFLA (vertical):** guess the admin sibling of a user route (`/api/user/x` → `/api/admin/x`); "don't infer regular-vs-admin from the URL path" — test the method + route.

---

## Phase 5 — Blind IDOR (write/DELETE returns `200 {success}` regardless)

- **Cross-account confirm:** mutate B's object as A, then log in **as B** and verify the change landed.
- **Out-of-band:** did B get a notification email / webhook?
- **Oracle:** real id → 200/404 vs non-existent id → different code/timing.

---

## Phase 6 — Escalate / chain (medium + medium = critical) — this is the bounty

- **BOLA → ATO:** change B's email/phone on a profile IDOR → trigger password reset → own B.
- **BOLA + BOPLA (mass-assignment):** object-update accepts `role:"admin"` / `is_admin:true` / `credit` / negative `quantity` (crAPI Ch.8) you shouldn't set.
- **BOLA → BOLA:** first leak yields the id the second needs.
- **BOLA + self-XSS → "IDOR + Stored XSS":** store XSS in a field another user renders (→ `web-xss-hunting`).
- **BOLA + race:** ownership check then action → HTTP/2 single-packet (Turbo Intruder).
- **GraphQL** target ⇒ `reference.md` §3 (alias-batch, `node()` back door, Clairvoyance); deep GraphQL belongs to the future `graphql-testing-method` (DVGA).

---

## Phase 7 — Prove it (EXIT gate) → evidence bundle

No finding exists until the rig reproduces the cross-account access. Terminal step:
```sh
python3 ~/bugcrowd/rig/verify/prove-idor.py --url "<full-target-URL-with-B-object-id>" \
    --name <target> --label <label> --method GET \
    --a-header 'Authorization: Bearer <JWT_A>' \
    --b-header 'Authorization: Bearer <JWT_B>' \
    --expect-marker '<string that uniquely identifies B'\''s object, e.g. B'\''s email/plate/order#>' \
    [--body '<json>'] [--extra-header '<traffic-id-hdr>'] \
    [--scope targets/<name>/scope.txt --oos targets/<name>/oos.txt]
```
It re-runs the scope-gate, issues the request as **B**, as **A**, and **unauthenticated**, body-diffs, and writes `targets/<name>/evidence/<label>-<ts>/` (`verdict.json` + captured responses + `summary.md`). `CONFIRMED` = A's response carries B's marker (cross-account read). For blind write/DELETE, prove via `--confirm-url` re-read as B. Score the skill against crAPI with `eval/cases.json`.

---

## Phase 8 — Report (VRT-rated)

One class per report, impact-first (table + template in `reference.md` §5). Bugcrowd VRT = **"varies depending on impact"**:
- **P1** — ATO, sensitive data at scale (card/PII), or destructive admin BFLA.
- **P2** — modify/delete another user's data, or read private-important (invoices/tickets/PII).
- **P3** — read/modify limited personal info.
- **self-only / no cross-user impact = P5 / N/A.**
Include: exact endpoint+method, numbered repro with **both** tokens (redacted) and exact responses, **two screenshots** (B legit vs A unauthorized on the *same* object), quantified blast radius, remediation (server-side per-request ownership+tenant check, deny-by-default, allow-list writable props).

---

## Pitfalls (don't burn reputation)
- **Content-diff, not size/status** — Autorize "Bypassed" on a public endpoint is a false positive; compare bodies.
- **Opaque ID ≠ safe** — RFC 9562: UUIDs aren't authorization. Leak-hunt instead of quitting.
- **self-only IDOR = N/A** — must be *another* user's object, confirmed cross-account.
- **≤5–10 records in any PoC** — never dump the DB; no PII printed by scripts; sleep + exit on 429. Mass extraction crosses from disclosure into unauthorized access.
- **Destructive actions (DELETE / balance change)** — prove reachability on **your own** B object; describe the cross-user impact, don't execute it on a stranger.
- **"Looks like IDOR" (scanner/AI/Autorize hint) = hypothesis** until the manual two-account replay + `prove-idor.py` reproduces it.
- Testing out-of-scope assets is itself unauthorized — re-read scope before reporting.

## References
- `reference.md` — full id-format taxonomy, complete HTTP bypass set, GraphQL techniques, tooling stack, chaining recipes, VRT table + report template, RoE/PoC-safety, and the crAPI drill map.
- `eval/cases.json` — crAPI v1.1.5 BOLA/BFLA/BOPLA cases (exact endpoints) the rig scores this skill against (rot detector).
- Research log: `~/Projects/bug-hunting-research/notes/access-api.md` (dated, source-cited).
