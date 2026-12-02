---
name: ssrf-method
description: Use when hunting Server-Side Request Forgery (SSRF) on a web or API target for a bug bounty or authorized pentest (Bugcrowd/HackerOne) — a top P1/P2 class. Covers discovery (URL params, webhooks, import-by-URL, PDF/image/screenshot renderers, file-fetchers, XXE→SSRF, open-redirect→SSRF chains), cloud metadata theft (AWS IMDSv1/v2, GCP, Azure, Alibaba — 169.254.169.254), blind SSRF via OOB (interactsh/Collaborator and the rig's own listener.js), filter/allow-list bypass (IP encodings, DNS rebinding, redirect-based, [::], octal/hex/decimal, enclosed-alphanumeric), and impact escalation (metadata creds → cloud takeover, internal port scan, internal service hit, gopher/dict/redis, RCE). Ends in a VRT-rated report. Plugs into the ~/bugcrowd/rig (scope-gate in, OOB evidence out). Reach for it on any feature that fetches a URL server-side, or any "can I make the server request something for me?" question.
---

# SSRF hunting (jacob) — a spoke on the ~/bugcrowd/rig

SSRF = you give the server a URL (or influence one), and the *server* makes the request — from inside the perimeter, with internal trust. Impact runs from "confirms a callback" (P4) to "stole cloud IAM credentials and took over the account" (P1). The rig gates it: **scope-gate before any active step, OOB-confirmed evidence before any finding, and the hard safety line — prove reachability, never pivot into or damage internal systems.**

> **Reality check:** the money is in the escalation, not the callback. Any SSRF hits internal infra; a *P1* SSRF reads `169.254.169.254` IAM creds or reaches an internal admin/RCE service. Your edge is (1) finding every server-side fetch, (2) a reliable OOB oracle for the blind ones, (3) a bypass ladder for allow-lists, and (4) escalating to a named internal asset **as proof, then stopping.**

---

## Phase 0 — Preconditions (ENTRY gate, hard)

1. **Scope.** Live target ⇒ green gate before any request:
   ```sh
   python3 ~/bugcrowd/rig/scope-gate/scope.py <url> --scope targets/<name>/scope.txt --oos targets/<name>/oos.txt
   ```
   Proceed only on `GREEN`. **SSRF is special: the *fetched* URL is the payload, but the *tested endpoint* is what scope governs — never aim the server at a third party's host or another program's asset.** OOB targets must be your own collaborator/listener.
2. **RoE.** The **traffic-ID header**. SSRF can reach internal/cloud infra — many programs cap SSRF PoC at "read metadata / hit my own OOB host, do not pivot". Read the brief's SSRF clause; honor it. **No internal port-scanning at scale, no reaching live internal data stores, no gopher-to-RCE on a real service — demonstrate the primitive and the *one* highest-value read, then stop.**
3. **Actor split.** `[Claude]` recon, payload crafting, OOB-listener correlation, reporting. `[You]` approve any escalation beyond a metadata read. The rig's `rig/verify/listener.js` + `listener.log` is a local OOB oracle; interactsh/Burp Collaborator are the hosted options.

---

## Phase 1 — Find the server-side fetch (discovery)

Any parameter or feature that takes a URL, hostname, or file path the server dereferences:
- **Obvious params:** `url=`, `uri=`, `dest=`, `redirect=`, `fetch=`, `path=`, `continue=`, `feed=`, `host=`, `site=`, `callback=`, `webhook=`, `image=`, `img=`, `source=`, `data=`, `domain=`, `proxy=`.
- **Features:** webhooks / callback URLs, "import from URL", avatar/image-by-URL, PDF/screenshot/thumbnail generators (headless browser = powerful SSRF), link previews/unfurlers, RSS/feed readers, XML parsers (→ XXE-SSRF), SAML, document converters, health-checks / "test connection", integrations that "verify" a URL.
- **Hidden:** `arjun` for URL-ish params; JS for client-built fetch URLs; `Referer`/`X-Forwarded-*` headers the backend re-requests.
```sh
katana -silent -u https://<target> -jc -d 3 -H '<traffic-id-hdr>' | grep -Ei 'url=|uri=|redirect=|dest=|webhook=|image=|fetch=|proxy=|feed=|callback='
arjun -u "https://<target>/api/<path>" -H '<traffic-id-hdr>'
```

---

## Phase 2 — Confirm (OOB first, it's usually blind)

Most SSRF is blind — no response echoed. Prove the server reached out:
```sh
# local OOB oracle (rig): start the listener, point the target at it, correlate the hit
node ~/bugcrowd/rig/verify/listener.js   # logs inbound requests to listener.log with a marker
# or hosted:
interactsh-client            # unique FQDN per test; shows DNS + HTTP hits
```
- Put a **unique marker** subdomain per probe (`<marker>.<oob-host>`) so a hit is unambiguously yours.
- **DNS hit but no HTTP** = SSRF that resolves but can't connect out (still often reportable; shows parsing + lookup).
- **Reflected/non-blind:** the fetched body comes back in the response — read internal pages directly.

---

## Phase 3 — Escalate to impact (this is the severity)

Point the confirmed fetch at high-value internal targets (`reference.md` §2):
- **Cloud metadata (the P1 move):**
  - AWS IMDSv1: `http://169.254.169.254/latest/meta-data/iam/security-credentials/<role>` → temp IAM creds.
  - IMDSv2 needs the `X-aws-ec2-metadata-token` PUT first — only reachable if the SSRF forwards headers / full requests.
  - GCP: `http://metadata.google.internal/computeMetadata/v1/` (+ `Metadata-Flavor: Google`).
  - Azure: `http://169.254.169.254/metadata/instance?api-version=2021-02-01` (+ `Metadata: true`).
  - Alibaba: `http://100.100.100.200/latest/meta-data/`.
- **Internal reach (demonstrate, don't ransack):** `http://127.0.0.1:<port>`, `http://localhost/admin`, internal hostnames from JS/docs, the one service that proves perimeter crossing.
- **Protocol smuggling (only if RoE allows, as a described capability):** `gopher://` → Redis/SMTP/HTTP-POST, `dict://`, `file://` (local file read), `http://user:pass@`.
- **Chains:** open-redirect on an allow-listed host → SSRF; XXE → SSRF; SSRF → RCE on a known-vuln internal service (describe, don't execute).

---

## Phase 4 — Bypass the allow-list / filter (when naive internal URLs are blocked)

Ladder (full table in `reference.md` §1):
- **IP encodings of 127.0.0.1 / 169.254.169.254:** decimal (`2130706433`), octal (`0177.0.0.1`), hex (`0x7f000001`), mixed, `0`, `[::1]`, `[::ffff:127.0.0.1]`, zero-pad.
- **DNS rebinding:** a name you control that resolves public on first lookup, internal on the second (TTL 0) — beats resolve-then-fetch TOCTOU (`rebind` services / your own).
- **Redirect-based:** allow-listed host returns `302` → `http://169.254.169.254/...` (server follows the redirect to the forbidden host).
- **Parser confusion:** `http://allowed@169.254.169.254/`, `http://169.254.169.254#allowed`, `http://169.254.169.254\@allowed`, `http://allowed.attacker.com`, `http://allowed.127.0.0.1.nip.io`, trailing dot, CR/LF, unicode/IDN.
- **Scheme / wrapper swaps**, double-URL-encode, missing-scheme, `//` protocol-relative.

---

## Phase 5 — Prove it (EXIT gate) → evidence bundle

An SSRF finding = **a server-attributable OOB hit (or a returned internal response) for a marker only you could set.** The rig's `web` oracle plus the OOB listener capture it; the OOB correlation is the mechanical pass:
```sh
# with the rig armed on the web surface, the OOB listener hit for your unique marker is the oracle pass
python3 ~/bugcrowd/rig/verify/prove.py "<tested-endpoint-with-SSRF-payload>" \
    --name <target> --label ssrf-<class> --expect '<unique-OOB-marker>' \
    [--scope targets/<name>/scope.txt --oos targets/<name>/oos.txt]
```
Bundle = `verdict.json` + the `listener.log` line showing the inbound request carrying your marker + the request you sent + (if creds read) a **redacted** proof the metadata endpoint responded (never the live secret material in the report body). For a metadata-creds read, prove the *endpoint responded with a credential-shaped body* — do not use or exfiltrate the credentials.

---

## Phase 6 — Report (VRT-rated)

Impact-first; one chain per report (template in `reference.md` §3). Bugcrowd VRT ("varies by impact"):
- **P1** — SSRF reading cloud metadata / IAM credentials, SSRF→RCE on an internal service, or internal admin-panel access with demonstrated impact.
- **P2** — SSRF reaching internal services / non-trivial internal data, or that reads sensitive internal endpoints (not just a callback).
- **P3/P4** — blind/OOB-only SSRF with no reachable internal impact demonstrated.
Include: the exact parameter/feature, the payload + any bypass used, the OOB proof (listener line / Collaborator), the highest-value asset reached (redacted), blast radius, remediation (allow-list by resolved IP + re-check after redirects, block link-local/private ranges, disable unused schemes, IMDSv2 + hop-limit).

---

## Pitfalls (don't burn reputation)
- **Prove reachability, then STOP.** One metadata read or one internal service hit is the PoC. Do not pivot, scan broadly, read live data, or touch the credentials you surfaced.
- **OOB target must be yours** — never aim the server at a third party's host; that's attacking a non-target.
- **Redacted creds only** — if you reach IAM credentials, show the response *shape*, never the secret; using them is unauthorized access.
- **Blind ≠ no bug** — a server-attributable OOB hit is a finding; quantify what it could reach.
- **Scope the tested endpoint, not the fetched URL** — but never make the server attack out-of-scope/third-party hosts.
- Honor the program's SSRF clause literally; some cap at "my OOB host only, no metadata." Re-read before reporting.

## References
- `reference.md` — full encoding/bypass table, per-cloud metadata paths + headers, protocol-smuggling recipes, OOB tooling, chaining, VRT table + report template, RoE/safety.
- Pairs with `api-idor-bola-method` (SSRF often lives behind an auth'd integration) and `web-xss-hunting` (blind-XSS OOB shares the listener).
