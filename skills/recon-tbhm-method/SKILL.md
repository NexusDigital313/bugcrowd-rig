---
name: recon-tbhm-method
description: Use at the START of a web/infra bug-bounty or authorized-pentest engagement (Bugcrowd/HackerOne) to map attack surface — Jason Haddix "The Bug Hunter's Methodology" (TBHM) recon + the ProjectDiscovery pipeline. Covers scope/seed-root expansion (ASN, acquisitions, reverse-WHOIS), subdomain enumeration (passive + brute + permutation), DNS resolution and HTTP probing, content/JS/parameter discovery, fingerprinting, and the two direct recon findings it yields on its own — subdomain takeover and exposed secrets/config — then prioritizes which assets to attack and hands the ranked surface to the matching vuln-class skill. Reach for it on any "where do I even start / enumerate the attack surface / find subdomains / what's exposed" question, or when onboarding a wide-scope or wildcard target.
---

# Recon — TBHM (Haddix) + ProjectDiscovery pipeline (jacob)

Recon turns a program's **named scope into the largest set of in-scope, live, fingerprinted attack
surface, then ranks what to attack.** Haddix's TBHM is the mental model; the ProjectDiscovery chain is
the mechanization. Recon is the **feeder** for every other method skill — it is not itself a vuln
class, except its two direct wins: **subdomain takeover** and **exposed secrets/config**.

Full research + a worked dry-run: `~/Projects/bug-hunting-research/NOTES.md` (method: recon / TBHM).

---

## RED LIGHT — the gate (read before any active step)

Recon splits into **passive** and **active**:

- **Passive OSINT sends NO packets to the target** — cert transparency (crt.sh), reverse-WHOIS
  (Whoxy), `gau`/wayback (third-party archives), Shodan/Censys lookups, GitHub/Google dorking. Safe to
  gather at any time; still only *report* assets inside program scope.
- **Everything active TOUCHES the target or its infra** — `puredns` brute, `dnsx`/`httpx` probing,
  `katana`, `ffuf`, `nuclei`, `arjun`. **No active step until the program scope + RoE are read AND you
  state `scope confirmed: <asset>`.** Honor the brief's rate limit, any "no automated scanning" clause,
  and any required identifier header. Never probe an out-of-scope host even if recon discovers it.
  Never scan/pivot through the network you are on.

Practice-green (OVAA/crAPI/labs/ranges you own) = run the whole chain freely. The gate only stops live
third-party targets. When unsure about scope or a technique, stop and ask jacob.

---

## Phase 1 — Scope & seed/root discovery (passive)

Parse the brief for seed roots + the **out-of-scope list** first. Then expand roots:

```sh
amass intel -org "<Org Name>"                 # org -> ASNs
amass intel -active -asn <ASN>                # ASN -> root domains from TLS certs (active: needs scope)
# acquisitions: Crunchbase / Wikipedia -> new roots (in scope only if the brief says acquisitions count)
# reverse-WHOIS: Whoxy / DomLink on org name + registrant email (recursive)
```
- **Read:** keep only roots you can tie to scope. An ASN often holds OOS tenants — verify each.
- **Reverse-WHOIS is the lowest-fidelity source** (Haddix's own caveat): parked/redirect/OOS noise.
  Verify every root before adding. → `roots.txt`.

## Phase 2 — Subdomain enumeration

```sh
# passive (safe)
subfinder -dL roots.txt -all -silent | anew subs.txt
amass enum -passive -df roots.txt        | anew subs.txt
# crt.sh per root (run before active tools)      | anew subs.txt
# active brute (TOUCHES infra -> scope-confirmed only)
puredns bruteforce best-dns-wordlist.txt -d <root> -r resolvers-trusted.txt | anew subs.txt
# permutation -> re-resolve loop
alterx -l subs.txt | puredns resolve -r resolvers-trusted.txt | anew subs.txt
```
- Union sources — `subfinder` ≠ `crt.sh` ≠ wayback surface different names.
- **Wildcard DNS is the #1 false positive** (everything resolves). `puredns`/`dnsx` wildcard detection
  is mandatory or the brute output is garbage. Use **trusted resolvers**, not random public ones.

## Phase 3 — Resolve + probe (confirm live)

```sh
dnsx  -l subs.txt -a -cname -resp -silent -o resolved.txt
httpx -l resolved.txt -sc -title -td -server -cdn -favicon -json -rl <limit> \
      -H 'X-Bug-Bounty: <as brief requires>' -o http.json
```
- `dnsx` CNAME chains → **takeover signal** (a CNAME to an unclaimed provider resource).
- `httpx`: status/title/tech/CDN/favicon-hash. A **CDN/WAF-fronted** host shows the CDN, not the
  origin — note it; don't mistake Cloudflare for the app stack.

## Phase 4 — Content / JS / parameters (per interesting host)

```sh
gau <host> | anew urls.txt ; waybackurls <host> | anew urls.txt ; uro < urls.txt > urls.clean
katana -u <host> -jc -d 5 -silent | anew urls.txt           # active crawl + JS parse
ffuf -u https://<host>/FUZZ -w raft-words.txt -ac -mc all -fs <baseline>   # auto-calibrate kills soft-404s
getJS --url <host> | jsluice urls -   ;  getJS --url <host> | LinkFinder -i - -o cli   # JS endpoints
getJS --url <host> | trufflehog filesystem --stdin   # JS secrets (or SecretFinder/mantra)
arjun -u <url>    # hidden params -> feed the vuln-class fuzzers
```

## Phase 5 — Fingerprint + vuln surface

```sh
nuclei -l http-live.txt -severity low,medium,high,critical -rl <limit> -o nuclei.txt   # skip 'info' = noise
nuclei -l resolved.txt  -t http/takeovers/                                             # takeover pass
# favicon hash (from httpx) -> Shodan http.favicon.hash:<h> ; uncover for shodan/censys/fofa by org
# GitHub dork: "<org>" password|api_key|internal-host ; Google: site: inurl: exposed .env/.git/swagger
```
**Always validate a nuclei/takeover hit manually — never auto-trust the template.**

## Phase 6 — Prioritize (the judgment step)

Attack-rank the surface: non-prod (`dev.`/`staging.`/`uat.`/`test.`), old/odd tech, forgotten hosts,
admin/login panels, acquisition-era assets, API gateways, anything not behind a CDN. Recon's payoff is
picking the soft target others skipped. Output = a ranked surface list + evidence.

---

## Direct recon findings (reportable on their own)

- **Subdomain takeover** — dangling CNAME to an unclaimed provider resource. Detect: `dnsx` CNAME →
  match **EdOverflow can-i-take-over-xyz** fingerprints → `subzy` / `nuclei http/takeovers/`.
  **Validate non-destructively:** confirm the provider's "unclaimed" fingerprint body and that it's
  claimable — **do NOT claim it.** PoC = the dangling CNAME + the fingerprint response (+ a benign
  claim only if the program explicitly permits). FP: providers that verify ownership first
  ("untidy-but-not-takeoverable"); OOS third-party SaaS.
- **Exposed secrets/config** — `.git/`, `.env`, backups, `swagger`/`actuator`, open buckets,
  default-cred admin panels, exposed dashboards (Kibana/Jenkins/Grafana). PoC = the exposure, not
  exploitation. Rank via the program's VRT.

Everything else recon surfaces → hand to the matching method skill (idor/auth/xss/ssrf/graphql/
android). **No auto-pivot machinery** — you pick the next skill from the ranked surface; recon just
produces it.

---

## False positives / signal hygiene

Wildcard DNS (filter) · CDN-fronted host mistaken for origin · reverse-WHOIS parked/OOS domains ·
nuclei info/low noise · third-party SaaS (usually OOS) · takeover "untidy-but-not-claimable" · dead
Wayback URLs (404 now) · soft-404s defeating `ffuf` (auto-calibrate `-ac`).

## Tooling

ProjectDiscovery: `subfinder dnsx httpx katana nuclei naabu uncover notify alterx`. Also `amass`,
`puredns`+`massdns`, `shuffledns`, `gau`/`waybackurls`, `uro`, `ffuf`/`feroxbuster`, `getJS`/`subjs`,
`LinkFinder`/`jsluice`/`trufflehog`, `arjun`/`paramspider`, `subzy`, SecLists + assetnote wordlists,
`anew` (dedupe). **Confirm every flag against the tool's `-h`** — spellings drift between versions.

Canonical one-liner (scope-confirmed targets only, rate-limited):
```sh
subfinder -d <root> -all -silent | dnsx -silent | httpx -silent -rl <limit> | katana -silent | \
  nuclei -severity low,medium,high,critical -rl <limit>
```
Automation (`reconftw`, Axiom fleets, `nuclei`+`notify` schedules) helps on wide scope but adds noise
and request volume — only where the program allows automated scanning, always rate-limited.

## Workspace

Findings/evidence under `~/bugcrowd/targets/<program>/` (recon notes, `roots.txt`, `subs.txt`,
`http.json`, the ranked surface). Keep it git-committed (durable copy) — commit only when jacob asks.
Report impact-first, exact repro, root cause + fix, one class per report, ranked via the program VRT.
