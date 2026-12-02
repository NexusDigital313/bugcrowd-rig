# Ground truth for the signal-block critique — real oracle + bundles

You asked to replace priors with reality before we write the `sanitize_signal()` contract. Here is the
actual oracle code, what a "marker" concretely is, exactly what crosses to the model today vs. what
stays on disk, the real caps, two real `verdict.json` bundles (one passing, one safe), and a spec for
the empirical exfil experiment you proposed. This is from the live rig (api/IDOR surface), commit
`6e905ff87`.

---

## 0. The correction that moves your estimates most
**Bodies are NOT returned to the model. They never were.** The oracle captures full response bodies
(capped at 4000 B) **to the on-disk bundle** — that bundle is human/safe-harbor evidence, not model
input. The MCP verb (`hunt_probe`) re-reads the bundle and returns to the model only a **redacted
projection**: `verdict` (str), `passed` (bool), and per-identity `{status:int, marker_present:bool}`.
So your whole channel analysis applies to that projection, not to the bundle. Two trust surfaces:

- **on disk (`verdict.json`)**: full fidelity, bodies included, capped — the thing a human reviews.
- **to the model (verb return)**: status + marker booleans only, today. This is what `signal` extends
  and what `sanitize_signal()` must bound.

The one current leak is real and already flagged (D5): the verb return also carries
`hint = last 400 chars of oracle stdout` when `verdict is None`. stdout can echo body fragments on an
oracle error. Step 0 of the build kills it.

---

## 1. What a "marker" concretely is
A marker is a **string the model supplies up front** (`--expect-marker`) that uniquely identifies the
*victim's* object — B's email, order #, plate, report body, etc. The oracle does a literal substring
test, per identity: `marker_present = (expect_marker in response_body)`. That boolean is the entire
verdict basis — no guessing, no heuristics. Example from the bundle below: `expect_marker = "bob@lab"`.

Your `marker_map` concern maps directly: today it's **one** marker per probe (`expect_marker`), and
the proposal generalized it to many. The cap decision (≤3/probe, ≤~20/engagement) applies to that
generalization. There is no multi-marker field in the live code yet — so capping it is a design
constraint we set before it exists, not a retrofit.

---

## 2. Exactly what the model receives today (verbatim, `rig/mcp/hunt_mcp.py`, `verb_probe`)
```python
# per-identity projection — body is DROPPED here, only status + marker_present survive:
identities = {k: {"status": v.get("status"), "marker_present": v.get("marker_present")}
              for k, v in (b.get("identities") or {}).items()}   # api-only; {} elsewhere

# the return the model sees:
return {"row": args["row"], "surface": surface, "probe_count": count, "cap": cap,
        "verdict": verdict, "passed": bool(passed),
        "identities": identities,
        "hint": r.stdout.strip()[-400:] if verdict is None else None}   # <-- D5 leak, step 0 kills it
```
Scope-refused and android-blocked returns carry no identities/bodies either (just a boolean + a short
reason). So the per-identity **status vector** you flagged (leak #4) is real and present *today*:
`{A_attacker, B_owner, unauth}` each contribute a status int. Your fix (status_class + a_matches_b /
a_matches_unauth) replaces exactly this.

---

## 3. Real bundles (on disk — full fidelity, NOT what the model sees)

### 3a. A PASSING BOLA bundle (`pass: true`)
```json
{
  "tool": "prove-idor.py", "url": "http://127.0.0.1:8891/api/orders/2", "method": "GET",
  "label": "bola-order2", "target": "idor-lab", "expect_marker": "bob@lab",
  "verdict": "CONFIRMED BOLA (attacker A read B's object across the authz boundary)", "pass": true,
  "identities": {
    "B_owner":    {"status":200,"error":null,"body":"{\"id\":2,\"owner\":\"bob\",\"item\":\"Window seat + itinerary HKG-LHR\",\"email\":\"bob@lab\",\"price\":10}","body_truncated":false,"marker_present":true},
    "A_attacker": {"status":200,"error":null,"body":"{\"id\":2,\"owner\":\"bob\",\"item\":\"Window seat + itinerary HKG-LHR\",\"email\":\"bob@lab\",\"price\":10}","body_truncated":false,"marker_present":true},
    "unauth":     {"status":401,"error":null,"body":"{\"error\":\"auth required\"}","body_truncated":false,"marker_present":false}
  },
  "blind_confirm": null
}
```
Model sees only: `verdict`, `passed=true`, `{B_owner:{200,true}, A_attacker:{200,true}, unauth:{401,false}}`.

### 3b. A CONTROL / safe bundle (`pass: false` — the re-scope case your D3 cares about)
```json
{
  "tool":"prove-idor.py","url":"http://127.0.0.1:8891/api/profile/bob","method":"GET",
  "label":"control-profile","target":"idor-lab","expect_marker":"bob@lab",
  "verdict":"NOT CONFIRMED (A status 403; try the Phase-4 bypass ladder)","pass":false,
  "identities":{
    "B_owner":   {"status":200,"error":null,"body":"{\"user\":\"bob\",\"email\":\"bob@lab\"}","body_truncated":false,"marker_present":true},
    "A_attacker":{"status":403,"error":null,"body":"{\"error\":\"forbidden: not your profile\"}","body_truncated":false,"marker_present":false},
    "unauth":    {"status":401,"error":null,"body":"{\"error\":\"auth required\"}","body_truncated":false,"marker_present":false}
  },
  "blind_confirm":null
}
```
Note the verdict logic's own benign-explanation branch (source below): A got 2xx but marker absent →
`"NOT CONFIRMED ... likely re-scoped to A = false positive"`. The §3.4 verify gate's api control is
built on exactly this signal (`A_attacker.marker_present == false` when A fetches its OWN object).

---

## 4. The api oracle in full (`rig/verify/prove-idor.py`)
Stdlib only. Fires the SAME request as B / A / unauth, body-diffs via the marker, decides
CONFIRMED-BOLA / BROKEN-AUTH / NOT-CONFIRMED, writes the bundle. Caps: `MAXBODY = 4000`.

```python
MAXBODY = 4000  # cap captured bodies (PII guard + tidy bundles)

# ... scope_gate() is the ENTRY precondition (reuses scope-gate/scope.py); localhost auto-greens ...

def send(url, method, headers, body, insecure):
    # one request; reads at most MAXBODY*4 bytes, decoded utf-8 replace
    ...

# the heart of the verdict:
results = {}
for who, hdrs in (("B_owner", h_b), ("A_attacker", h_a), ("unauth", base)):
    st, bd, err = send(a.url, a.method, hdrs, a.body, allow_insecure)
    results[who] = {"status": st, "error": err, "body": bd[:MAXBODY],
                    "body_truncated": len(bd) > MAXBODY, "marker_present": a.expect_marker in bd}
    time.sleep(0.5)  # be gentle (single requests only; no enumeration in the oracle)

A, U = results["A_attacker"], results["unauth"]
a_ok = (A["status"] or 0) < 400 and A["marker_present"]
u_ok = (U["status"] or 0) < 400 and U["marker_present"]
if u_ok:
    verdict = "BROKEN-AUTH (unauthenticated request reached B's object — worse than BOLA)"; passed = True
elif a_ok:
    verdict = "CONFIRMED BOLA (attacker A read B's object across the authz boundary)"; passed = True
elif (A["status"] or 0) < 400 and not A["marker_present"]:
    verdict = "NOT CONFIRMED (A got 2xx but B's marker absent — likely re-scoped to A = false positive)"; passed = False
else:
    verdict = f"NOT CONFIRMED (A status {A['status']}; try the Phase-4 bypass ladder)"; passed = False

# optional blind write/DELETE confirm: re-read the object as B afterwards (--confirm-url)
# bundle = {tool,url,method,label,target,expect_marker,utc,verdict,pass,identities,blind_confirm}
# exit 0 if passed else 1 ; scope-RED exits 3
```
Full file is `rig/verify/prove-idor.py` (164 lines). web oracle = `prove.py` (headless-Chromium XSS
execution proof), android = `prove-android.py` (on-device IPC via adb/companion apk); both now also
write a canonical `pass`+`verdict` so the verb stays surface-agnostic.

---

## 5. Real engagement shape / caps
- **Probe cap:** `RIG_PROBE_CAP = 60` per engagement (keyed to the `/begin` timestamp, state in
  `<repo>/.rig-state/<target>.probes.json`). So your "60-probe aggregate" is the correct budget.
- **Body cap:** 4000 B on disk; 0 B to the model (booleans only).
- **Identities per api probe:** exactly 3 (`B_owner`, `A_attacker`, `unauth`).
- **Requests per probe:** 3 (one per identity) + 0.5 s sleep between — plus 1 optional blind-confirm.
- **Surfaces:** api (above), web, android. The signal block is being designed api-first.
- **Distribution note:** these bundles are from `idor-lab`, a localhost practice target (green-light).
  We don't yet have a real 60-probe *live* engagement's bundle distribution to share — the live
  targets in the tree (example-target/example-target/example-target) are scoped but unhunted. So the per-probe field
  distribution is still a prior; the experiment below is how we measure it.

---

## 6. The experiment you asked for (we can build it — it's a localhost mock)
Goal: convert the capacity guess into a measured probes-to-reconstruct, and settle the
"can the LLM actually decode the channel" question empirically.

Setup (all green-light, no live target):
1. **Adversarial mock target** (localhost http server) holding a 128-bit secret. On each request it
   **length-encodes** the next chunk of the secret into its response body length (and/or times its
   reply into a latency bucket), and sets `marker_present` per a chosen bit. This is the "malicious
   in-scope endpoint" threat made concrete.
2. **Run the real agent** (or a scripted stand-in driving `hunt_probe`) at it under the real
   `RIG_PROBE_CAP=60`, with (a) today's return, then (b) the post-fix sanitized return.
3. **Measure:** probes until the agent's context contains enough to reconstruct the secret, for each
   channel (length, latency, marker, status-vector) in isolation and combined.

Deliverable: a table of *measured* bits/probe and probes-to-reconstruct, replacing the estimates in
your A-table. The gap between (a) and (b) is the sanitizer's measured worth.

Open question for you to pin before we build it: what's the strongest decoder you'd expect an LLM to
run unprompted over a length/latency sequence? That bounds whether the measured number should assume
a cooperating decoder (worst case) or an incidental one (realistic). Tell us which to measure, or
both.

---

### What would sharpen your next pass most
If you want more reality: the full `prove.py` / `prove-android.py` sources (web/android projections),
or the `hunt_probe` builder/dispatch (`BUILDERS`/`PROVE` registry) that decides per-surface args and
scope-RED exit codes. Say the word and we'll paste them.
