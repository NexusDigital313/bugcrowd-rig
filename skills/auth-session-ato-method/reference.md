# auth-session-ato-method — reference

## §1 Password-reset attack ladder
| Flaw | Test | Impact |
|---|---|---|
| Host-header poisoning | `Host:` / `X-Forwarded-Host:` / `X-Host:` = attacker.com; dangling `Host` + absolute `X-Forwarded-Host` | token in attacker link → P1 |
| Token in response | reset-request body/redirect/`Location`/`Referer` leaks token or sets it client-side | P1 |
| Token not bound | token issued for A confirms reset for B (`?email=B&token=<A's>`) | P1 |
| Weak token | sequential, timestamp, short, `md5(email)`, `md5(time)`, incrementing — predict/brute in window | P1/P2 |
| No-token accept | reset-confirm with empty/missing/`null`/`true` token | P1 |
| Param injection | `email=victim&email=attacker`, array `email[]`, `cc:`, `%0d%0a` CRLF add-recipient, unicode-normalize collision | P1/P2 |
| Response manipulation | OTP/step returns `{success:false}` but state changed; `403`→`200`; replay "verified"; skip step by direct-browse | P1/P2 |
| Race / reuse | parallel reset for A+B; token reuse after use; link valid after login | P2 |
| Link TTL / no-expire | old link still works; no single-use | P2/P3 |

## §2 JWT attacks (`jwt_tool`, `hashcat -m 16500`)
| Attack | How | Note |
|---|---|---|
| `alg:none` | header `{"alg":"none"}`, drop signature, edit claims | server trusts unsigned |
| RS→HS confusion | server expects RS256, accepts HS256; HMAC-sign with the RSA **public** key bytes as secret | fetch pubkey from `/jwks.json`, cert, or TLS |
| Weak HS secret | `hashcat -m 16500 token rockyou.txt` / `jwt_tool -C -d wordlist` | mint any user offline |
| `kid` injection | `kid` = path traversal (`../../dev/null` → empty key → sign w/ empty), SQLi, command | key-selection abuse |
| `jku`/`x5u` | point to attacker-hosted JWKS/cert; server fetches verification key | if host not allow-listed |
| Claim abuse | no `exp` check, accepts expired, trusts `role`/`admin`/`tenant`/`sub` in token | privilege/user swap |
| No rotation | token still valid after password change / logout | session-invalidation P2 |
`jwt_tool <token> -M at` runs the full playbook; `-X a` = alg:none; `-X k -pk pub.pem` = RS/HS.

## §3 OAuth / SSO matrix
| Flaw | Test |
|---|---|
| `redirect_uri` weak match | `//attacker`, `?next=`/`&redirect=` append, `.attacker.com`, path-append `allowed.com/../`, open-redirect chain on allowed host, missing exact-match |
| Token/code theft | code/token to attacker redirect; implicit token in URL leaks via `Referer`/history |
| Missing `state` | login-CSRF, account-link hijack (link your IdP to victim session) |
| Pre-ATO | register victim email before they do; unverified social email overwrites/links existing local account |
| IdP mix-up | `iss` not validated; code from IdP-A accepted at IdP-B endpoint |
| Code reuse | auth code replayable; not single-use |

## §4 Report template (ATO)
```
Title: [Full/Partial] Account Takeover via <mechanism>
Severity: P1|P2  (VRT: <path>)  — interaction: none|victim-click|precondition
Endpoints: <issue/change/validate paths>
Chain (numbered, A=attacker B=victim, both tester-owned):
 1. <primitive — e.g. IDOR writes B.email> (bundle: <path>)
 2. <delivery — trigger reset/verify>
 3. <takeover — log in as B>  (screenshots: B-before, B-after-as-A)
Impact: who (any user / admin), how many, zero-interaction?
Root cause + fix: bind reset token to account+TTL; ignore client Host; verify alg/sig/redirect_uri allow-list; rotate session on credential change.
```

## §5 PoC safety
- A/B accounts you own only; never reset/OTP to foreign addresses; never log into a real user.
- Token/OTP brute = windowed, rate-aware, stop on 429, show the pattern not a real run.
- Don't lock anyone out; keep races inside A/B.
- self-only credential quirk = N/A; must cross to B.
