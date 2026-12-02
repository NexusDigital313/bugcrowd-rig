# api-idor-bola-method — operational reference

Companion to SKILL.md. Long tables + the crAPI drill map. Research provenance (dated sources) lives in
`~/Projects/bug-hunting-research/notes/access-api.md`.

## §1 Identifier format → how you obtain another user's ID
Non-sequential IDs do **not** remove BOLA; they change acquisition from *guess* to *leak*. RFC 9562 §6.9:
UUIDs "MUST NOT be used as security capabilities."

| Format | Example | Acquisition |
|--------|---------|-------------|
| Sequential int | `1042`, `report_id=7` | Direct enumerate ±1 (cap ≤5–10). Best case. |
| Base64/hex-wrapped int | `SW52b2ljZToxMDQy` = `Invoice:1042` | Decode → change int → re-encode. |
| Mongo ObjectID | `507f191e810c19729de860ea` | First 4 bytes = unix time; ⚠situational, mostly leak-hunt. |
| UUIDv1 | `6ba7b810-9dad-11d1-80b4-…` | ⚠"sandwich": mint one before + one after the victim action, brute the timestamp/clock-seq between them. Only v1 (has MAC+time); rare now. |
| UUIDv4 / v7 / random / hash | opaque | **Leak-hunt.** Another endpoint discloses it: search/listing feeds, activity/posts, CSV/PDF export, `Referer`, verbose error, email/notification, embedded in HTML/JS. Direct brute is futile — expected, not a dead end. |

**Leak-hunt checklist:** list endpoints → collection/search/feed endpoints → export/report endpoints →
error messages → notification payloads → `Referer`/analytics → other users' public profile objects.

## §2 HTTP-level bypass set (naive swap → 403)
Run top-to-bottom; stop at first 200-with-B's-data:
1. **Verb:** `GET`→`POST`/`PUT`/`PATCH`/`DELETE`/`HEAD`/`OPTIONS`. Authz frequently only guards GET.
2. **Path:** trailing `/`; `//`; `/%2f`; `;/`; `%00`, `%20`, `.json`/`.xml` suffix; UPPER/lower; matrix `;id=`.
3. **Param pollution:** `?id=SELF&id=<B>` and `?id=<B>&id=SELF` (which wins varies); duplicate in body+query.
4. **Type confusion:** `{"user_id":[<B>]}` (array), `{"user_id":"<B>"}` vs int, `{"user_id":{"$ne":null}}` (NoSQL).
5. **Location mismatch (2nd-order):** authz on path, action on body → `POST /users/SELF/update {"user_id":<B>,...}`.
6. **Content-type swap:** `application/json` ↔ `xml` ↔ `x-www-form-urlencoded` (different deserializer/authz).
7. **Headers:** `X-Original-URL`/`X-Rewrite-URL: /admin/...`; `X-Forwarded-For: 127.0.0.1`; custom `X-User-Id`, `X-UID`, `X-Account`.
8. **Sentinels:** `-1`, `0`, `me`, `self`, `current`, `*`, empty, huge, non-existent.
9. **BFLA:** guess admin sibling routes (`/api/user/x`→`/api/admin/x`, `/export_all`, `/v1/…/all`); flip method on a known route. Don't assume regular-vs-admin from the path.

## §3 GraphQL BOLA (when the target speaks GraphQL)
- **Fingerprint:** `graphw00f`. **Recover disabled schema:** `Clairvoyance` (uses "Did you mean" suggestions) / `graphql-path-enum`.
- **Field-level gap:** top-level `user(id:x)` may enforce authz but nested `organization.members.email` does not.
- **Relay `node(id:"…")` back door:** named query blocked, generic `node()` reaches the same object; the id is base64 `type:intID` — decode, change int, re-encode.
- **Named fragments** skip the authz walker; **alias batching** = 50 objects/1 request (beats per-request rate limit): `{ u1:user(id:1){email} u2:user(id:2){email} … }`.
- Deep GraphQL testing → future `graphql-testing-method` skill (DVGA lab). This skill only points here.

## §4 Tooling
- **Proxy:** Burp Pro (Repeater/Intruder/Logger++) or Caido.
- **Authz replay:** **Autorize** (3-way: owner/attacker/unauth, color-coded), **Auth Analyzer** (parallel sessions), **AuthMatrix**/**Authz** (role×request grid).
- **Discovery:** `arjun`, Param Miner, `katana`, `gau`/`waymore`, `jsluice`, `ffuf`/`feroxbuster` (+SecLists).
- **GraphQL:** `graphw00f`, `Clairvoyance`, `graphql-path-enum`, `BatchQL`.
- **Mobile:** `apktool`, `jadx`, `Frida`/`objection`.
- **Rig:** `prove-idor.py` (this repo) for the EXIT bundle.

## §5 VRT rating + report template
Bugcrowd VRT: IDOR = **"varies depending on impact."**
- **P1** ATO · admin/destructive BFLA · sensitive data (card/PII) at scale.
- **P2** modify/delete another user's data · read private-important (invoice/ticket/PII).
- **P3** read/modify limited personal info (name/address).
- **P4** unimportant data. **P5/N-A** self-only, no cross-user impact.

```
Title: BOLA — <verb> another user's <object> via <endpoint>
Summary: One sentence, exact endpoint+method, impact.
Steps to reproduce:
  1. As victim B (token redacted), <create/observe object> → note id/marker <X>.
  2. As attacker A (token redacted), send: <method> <path with B's id> [body].
  3. Response returns B's <marker> — see screenshots (B legit / A unauthorized, same object).
Impact: <who can read/modify what; quantified blast radius, e.g. "all N order UUIDs from /search">.
Remediation: server-side per-request object-ownership + tenant check; deny-by-default; allow-list
  writable properties; unpredictable IDs are defense-in-depth, NOT the control.
CVSS: v4.0 vector (VC/VI/VA express cross-tenant severity better than v3.1).
Attachments: prove-idor evidence bundle (verdict.json + responses + screenshots).
```

## §6 RoE / safe PoC (the gate, restated)
Two accounts you own · stop at PoC · **≤5–10 records**, never a DB dump · no response PII printed in
scripts · sleep between requests · exit on 429 · body-diff before claiming · destructive ops (DELETE,
balance) proven only against your own B object · re-read scope (testing OOS is itself unauthorized).

## §7 crAPI drill map (local practice — auto-green, http://localhost:8888)
| Challenge | Class | Recipe |
|-----------|-------|--------|
| Ch.1 vehicle location | BOLA (opaque, leaked) | leak `vehicleid` from `GET /community/api/v2/community/posts/recent` → `GET /identity/api/v2/vehicle/<B-guid>/location` as A |
| Ch.2 mechanic reports | BOLA (2nd-order, sequential) | `POST /workshop/api/merchant/contact_mechanic` → `report_link` carries `report_id` → decrement it |
| Ch.7 delete video | BFLA (vertical) | predictable admin route + `DELETE` on another user's `video_id` |
| Ch.8 free item / Ch.9 +$1000 | BOPLA (mass-assign) | `POST /workshop/api/shop/orders` with **negative `quantity`** → credit increases |
| Ch.4/5/10 | Excessive exposure / internal-prop write | list/dashboard endpoints leak/accept internal props (feeds BOLA leak-hunt) |

Run the whole set through `eval/cases.json` once crAPI is up (`docker compose up` in `practice/crAPI/deploy/docker`, needs OrbStack engine running).
