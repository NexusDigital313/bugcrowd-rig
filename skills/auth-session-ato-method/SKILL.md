---
name: auth-session-ato-method
description: Use when hunting authentication / session / account-takeover (ATO) bugs on a web or API target for a bug bounty or authorized pentest (Bugcrowd/HackerOne) — the highest-severity P1/P2 class. Covers password-reset flaws (host-header poisoning, token leakage/predictability, no-token reset, response manipulation), JWT attacks (alg=none, HS/RS confusion, weak secret, kid/jku/x5u injection), OAuth/SSO (redirect_uri, open-redirect token theft, state/CSRF, IdP mix-up, pre-account-creation), session fixation/invalidation, MFA/2FA bypass, and the pre-ATO primitive (victim email/phone change via IDOR → reset → own the account). Ends in a VRT-rated report. Plugs into the ~/bugcrowd/rig (scope-gate in, evidence bundle out). Reach for it on any login/reset/SSO/token surface, or any "can I take over another user's account?" question.
---

# Auth / Session / ATO hunting (jacob) — a spoke on the ~/bugcrowd/rig

Authentication is *who you are*; this skill is about breaking that claim — logging in as someone else, resetting their credential, or forging their token. **ATO is the top-dollar outcome of a bug bounty: full ATO is P1, partial/assisted ATO is P2.** The rig gates it: **scope-gate before any active step, evidence bundle before any finding, and the "log in as the victim" proof is the EXIT gate — not a claim.**

> **Reality check:** most ATOs are *chains*, not a single bug. A profile IDOR that changes the victim's email (primitive) + the reset flow (delivery) = ATO (impact). Your edge is (1) mapping every credential-issuing and credential-changing path, (2) finding the one step that trusts attacker-controlled input, and (3) proving the takeover on *your own* second account — never a stranger's.

---

## Phase 0 — Preconditions (ENTRY gate, hard)

1. **Scope.** Live target ⇒ green gate before any request:
   ```sh
   python3 ~/bugcrowd/rig/scope-gate/scope.py <url> --scope targets/<name>/scope.txt --oos targets/<name>/oos.txt
   ```
   Proceed only on `GREEN`. `RED` = stop. Practice labs (PortSwigger, `~/bugcrowd/practice/*`, localhost) are auto-green.
2. **RoE.** The **traffic-ID header** on every request. **TWO accounts** — A (attacker) and B (victim), both yours. Password-reset and MFA tests touch email/SMS infrastructure: stay inside your own accounts; never trigger resets or codes to addresses you don't own.
3. **Actor split.** `[Claude]` recon, token analysis, scripted probing, the reproduce step, reporting. `[You]` hold the interactive Burp session, the victim-B login, and the real inbox for reset links / OTP. `[claude-in-chrome MCP]` drives a second authed tab for the "logged in as B after takeover" screenshot.

---

## Phase 1 — Map every credential path (you can't break a flow you haven't enumerated)

Queue every endpoint that **issues, changes, or validates** identity:
- **Issue:** `/login`, `/token`, `/oauth/*`, `/sso/*`, `/saml/*`, refresh-token endpoints.
- **Change:** password change, **email change**, **phone change**, reset-request, reset-confirm, MFA enroll/disable, "set recovery".
- **Validate:** MFA/OTP verify, magic-link verify, device-trust / "remember me".

```sh
katana -silent -u https://<target> -jc -d 3 -H '<traffic-id-hdr>' | grep -Ei 'login|logout|reset|forgot|password|token|oauth|sso|saml|verify|otp|mfa|2fa|email|phone|recover|session'
```
Pull the client JS: reset-token format, where the OAuth `redirect_uri`/`state` come from, JWT structure, cookie flags. `/.well-known/openid-configuration` and `/jwks.json` expose the whole OAuth/JWT posture.

---

## Phase 2 — Password reset (the richest ATO surface)

Work the ladder (full set in `reference.md` §1):
- **Host-header poisoning:** reset link built from `Host` / `X-Forwarded-Host` → send `Host: attacker.com`, victim's token lands in *your* link. Classic P1.
- **Token weakness:** sequential / timestamp / short / MD5(email|time) tokens → predict or brute within the window. Leaked in the response body, redirect, or `Referer` to a third party.
- **No-token / token-not-bound:** reset-confirm accepts any/empty token, or a token issued for A resets B (token not bound to account). Test A's token against B's `?email=B`.
- **Response/status manipulation:** OTP/reset step returns `{success:false}` but the state changed; or change `403`→`200`, strip a step, replay the "verified" response.
- **Account/email param injection:** `email=victim@x.com&email=attacker@x.com`, array, cc, or `%0a` CRLF to add a recipient.
- **Race:** request reset for A and B together; token collision / reuse.

---

## Phase 3 — JWT & token forgery

If sessions are JWTs (`reference.md` §2):
- **`alg:none`** — strip the signature, set `"alg":"none"`, flip `sub`/`uid`/`role`.
- **HS/RS confusion** — server verifies RS256 but accepts HS256; sign with the *public* key as the HMAC secret.
- **Weak HMAC secret** — crack HS256 offline (`hashcat -m 16500`, `jwt_tool`, rockyou) → mint any user.
- **`kid` / `jku` / `x5u` injection** — `kid` path traversal / SQLi, or point `jku`/`x5u` at your hosted JWKS.
- **Claim abuse** — no `exp`, accepts expired, trusts `role`/`admin`/`tenant` in the token, `sub` swap.
- **No rotation on password change / logout** — stolen token still valid → session-invalidation finding.

---

## Phase 4 — OAuth / SSO

High-severity, often-missed (`reference.md` §3):
- **`redirect_uri` manipulation** — weak match lets you redirect the `code`/token to attacker (`//attacker`, `?next=`, path append, `.attacker.com`, open-redirect chain). Token theft = ATO.
- **Missing/replayable `state`** — login CSRF / account-link hijack.
- **Pre-account-takeover** — register the victim's email before they do via social login; or unverified-email social login overwrites a password account ("login with Google" lands on an existing local account).
- **IdP mix-up / `iss` not checked**, code reuse, implicit-flow token in URL leaking via `Referer`.

---

## Phase 5 — MFA / session

- **MFA bypass:** direct-browse past the OTP step, response manipulation, missing server-side enforcement, OTP brute (no rate limit), reuse/backup-code flaws, "remember device" forgeable cookie.
- **Session:** fixation (login doesn't rotate the id), no invalidation on logout/password-change, long-lived or forgeable session cookies, CSRF on auth-state-changing actions.

---

## Phase 6 — The pre-ATO chain (medium + medium = P1) ⭐ — this is the bounty

The most reliable ATO: **own the recovery channel, then recover.**
1. Find an IDOR/BOPLA that writes the **victim's email or phone** (→ `api-idor-bola-method`) — the primitive.
2. Point it at your address.
3. Trigger the normal "forgot password" / "verify new email" — the link now comes to you.
4. Reset → log in as B. That's the impact that turns a P3 IDOR into a **P1 ATO**.

Other chains: open-redirect + OAuth = token theft; self-XSS + login-CSRF = exploitable XSS; host-header reset + no token binding = zero-interaction ATO.

---

## Phase 7 — Prove it (EXIT gate) → evidence bundle

**An ATO is not claimed — it is demonstrated by logging into B's account with something A controls.** The primitive (the IDOR write, the forged token, the leaked reset link) is reproduced through the rig's `api` oracle:
```sh
python3 ~/bugcrowd/rig/verify/prove-idor.py --url "<credential-change-or-reset-endpoint>" \
    --name <target> --label atophase --method POST \
    --a-header 'Authorization: Bearer <JWT_A>' --b-header 'Authorization: Bearer <JWT_B>' \
    --expect-marker '<the victim-scoped value you changed>' \
    [--body '<json>'] [--extra-header '<traffic-id-hdr>'] \
    [--scope targets/<name>/scope.txt --oos targets/<name>/oos.txt]
```
The **takeover step itself** (log in as B via the link/token/credential you obtained) is a human-driven relay: `[You]` complete the login in a clean session, `[claude-in-chrome MCP]` captures B's authenticated dashboard. Bundle = the primitive's `verdict.json` + the two before/after session screenshots + the exact reset/token artifact (redacted). No stranger's account is ever accessed — prove the full chain on A→B, both yours.

---

## Phase 8 — Report (VRT-rated)

Impact-first; one chain per report (template in `reference.md` §4). Bugcrowd VRT:
- **P1** — full ATO (zero/low interaction): host-header reset, JWT forgery to any user, OAuth token theft, pre-ATO email-change chain, auth bypass to admin.
- **P2** — assisted/conditional ATO (needs victim interaction or a precondition), MFA bypass, session not invalidated on password change, OAuth account-link hijack.
- **P3** — weak session/token hygiene without a demonstrated takeover.
- **no demonstrated cross-account takeover = N/A.**
Include: the full chain numbered, both tokens/links (redacted), the "logged in as B" screenshot pair, blast radius (any user? admin? zero-interaction?), remediation (bind reset tokens to account+short TTL, ignore client Host, verify `alg`/signature/`redirect_uri` allow-list, rotate sessions on credential change).

---

## Pitfalls (don't burn reputation)
- **Prove the takeover, don't assert it** — "the token looks weak" is a hypothesis until you log in as B.
- **Your accounts only** — never send a reset/OTP to an address you don't own; never access a real user's account even if you can.
- **No brute at scale** — token/OTP brute is a *windowed, rate-aware* PoC (≤ a handful, show the pattern, stop on 429), never a real credential-stuffing run.
- **Don't lock people out** — reset races and email-change tests stay inside A/B.
- **self-only = N/A** — resetting your *own* password via a quirk isn't a finding; crossing to B is.
- Re-read scope before reporting; an out-of-scope SSO/IdP host is unauthorized.

## References
- `reference.md` — full reset ladder, JWT attack table + `jwt_tool`/`hashcat` recipes, OAuth/SSO matrix, MFA/session checks, chaining recipes, VRT table + report template.
- Pairs with `api-idor-bola-method` (the pre-ATO primitive) and `web-xss-hunting` (XSS→session theft).
