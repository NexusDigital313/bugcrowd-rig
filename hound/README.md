# hound

An access-control bug hunter that works from your own traffic. It finds and confirms bugs with **no model
calls**. Claude is used only to draft the report and to run a skeptical pre-submit check, and that check
learns from your real triage outcomes.

Stdlib Python 3.9+, no dependencies. Model calls go through `claude -p` with no tools, billed to your plan.

## Why this shape
Most paid web bugs are broken access control, and most rejected reports are duplicates, by-design, or
overstated. So hound:
1. **Tests authz mechanically.** Every request you made as account A is replayed as account B and with no
   credentials. A leak is A's own identity values (email, name, id from `/me`-style responses) showing up
   in B's 2xx response. Public data (same response, no identity values) is never a finding.
   It also **swaps ids**: B's own request with one of A's object ids put in its place, which catches
   endpoints that check a session/account parameter but not the object. Markers include **content A
   wrote** (text it submitted in POST/PUT bodies), so leaks with no email or name are caught too. Swaps
   cover ids in the path, the query and JSON bodies, including GraphQL variables.
2. **Confirms with a control.** A candidate is rerun twice, then the actor fetches its *own* object on the
   same endpoint. If that also shows A's values, they are boilerplate and the candidate is refuted.
3. **Ranks by expected payout.** Enumerable ids, sensitive nouns, PII and newness first.
4. **Hunts what changed.** `hound snap` / `hound js` / `hound diff` show endpoints that are new since last
   time: new code is where unreported bugs are.
5. **Learns from triage.** `hound outcome` records what happened to each report; the pre-submit check
   reads that history per bug class.

## Setup (once, on a Mac)
```sh
git clone -b hound --single-branch https://github.com/NexusDigital313/bugcrowd-rig ~/hound-repo
bash ~/hound-repo/hound/bin/setup.sh      # asks y/n before each step; safe to rerun
```
It links `hound`, installs mitmproxy, Java and the Android SDK, creates a rootable "hound" emulator and
puts mitmproxy's certificate inside it, so app traffic can be recorded. Your phone is never modified.

## Android app
```sh
hound init acme --scope api.acme.com
hound apk com.acme.app        # copy the app from your phone (USB debugging on) to the emulator
hound capture alice           # use the app as alice in the emulator, press Enter when done
hound capture bob
hound hunt                    # reads ~/hars/acme/
```
Apps that pin their certificate send nothing through the proxy; capture says so.

## Use (short)
```sh
hound init acme --scope api.acme.com            # once per program
hound hunt ~/hars/acme                          # alice.har, bob.har in that folder; rerun any time
hound report 3                                  # for a confirmed finding
```

## Use (each step)
```sh
ln -s "$PWD/bin/hound" /usr/local/bin/hound
hound init acme --scope api.acme.com --scope '*.acme.com' --oos status.acme.com
# browse the app as each test account; save a HAR per account
#   Chrome DevTools → Network → ⋯ → Save all as HAR      or      mitmdump --set hardump=alice.har
hound import alice.har --as alice
hound import bob.har --as bob
hound map                 # endpoints by expected value
hound authz               # replay as the other account + no creds
hound verify all          # rerun + own-object control
hound findings
hound gaps                # what to browse next, as which account (unlocks swaps + controls)
hound report 3            # draft + pre-submit check  -> ~/.hound/programs/acme/reports/F3.md
hound outcome 3 accepted --payout 750
hound snap; hound js; hound diff     # next week: what changed
hound                     # interactive console
```
Optional: `~/.hound/programs/<p>/brief.md` (program rules, known issues) is read by the pre-submit check.
`hound id set alice --marker alice-unique-string` adds a marker you planted in alice's data.

## Safety
- Every request passes the scope gate (`scope.txt`, `oos.txt` wins; empty scope = nothing goes out).
- GET/HEAD/OPTIONS only. State-changing replays need `hound allow-write '<template>'`, one endpoint at a
  time, and should only target objects your own test accounts own.
- Rate limit `HOUND_RATE` (default 2/s), per-run cap `HOUND_CAP` (default 300), no redirects followed.
- Credentials live in `identities.json` (0600), are never printed, and are redacted in report transcripts.
- Only test accounts you own. Stop at proof of concept.

## Limits
- Replays captured requests; it does not invent new ones. Coverage = what you browsed.
- Markers come from `/me`-style responses and from content each account submitted. Planting unique text
  in every editable field of each test account (profile, notes, addresses) raises recall the most.
- GraphQL: each operation is its own endpoint; queries are replayed and their variables swapped,
  mutations and persisted queries (no query text) never are.
- Writes are not tested unless you opt an endpoint in with `hound allow-write`.
- No chaining yet (IDOR → token → ATO); severity is the floor the evidence supports.

Test: `sh tests/selftest.sh` (71 checks against a deliberately buggy local API, including a trap the
control must refute).
