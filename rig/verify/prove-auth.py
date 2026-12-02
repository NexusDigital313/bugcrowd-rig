#!/usr/bin/env python3
"""prove-auth.py — the authentication / ATO EXIT adapter for the hunter rig.

The rig's exit precondition: no finding until the primitive is REPRODUCED into a canonical
pass/verdict.json bundle. For auth the mechanical pass is: a request bearing a FORGED or
ILLEGITIMATELY-OBTAINED credential (a forged JWT, a leaked/predicted reset token, a token not
bound to the account) reaches a VICTIM-scoped resource — i.e. B's marker comes back — where an
unauthenticated request cannot. Optionally an OOB listener hit proves a reset-token / credential
EXFIL. Both are facts, not judgments.

Identities fired (single requests, RoE-light):
  - forged   : --forged-header (the forged/obtained credential) [+ --extra-header]
  - baseline : --baseline-header (a LEGIT but different attacker A — control) [optional]
  - unauth   : --extra-header only
Decision mirrors prove-idor: unauth-reaches => BROKEN-AUTH; else forged-reaches => AUTH BYPASS;
else OOB hit => credential exfil; else NOT CONFIRMED.

The FULL takeover (interactively logging in as B) is a human relay captured at the §3.4 verify
step — this oracle proves the primitive mechanically, never asserts the takeover.

Stdlib only (urllib). Scope gate = ENTRY (RED -> exit 2). No response body returned to the model
(capped, on-disk only). Your own A/B accounts and your own OOB host ONLY.

Usage:
  prove-auth.py --url "https://t/api/me" --name <target> --label jwt-forge \
      --forged-header 'Authorization: Bearer <forged-or-obtained>' \
      --expect-marker 'victimB@bugcrowdninja.com' \
      [--baseline-header 'Authorization: Bearer <legit_A>'] [--extra-header 'X-Bug-Bounty: u'] \
      [--method GET] [--body '...'] [--oob-marker <m> --listener-log f] [--scope f --oos f] [--insecure]
"""
import argparse, json, os, ssl, subprocess, sys, time
import urllib.request, urllib.error
from urllib.parse import urlparse
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
RIG = os.path.dirname(HERE)
WS = os.environ.get("RIG_REPO") or os.path.dirname(RIG)
SCOPE_GATE = os.path.join(RIG, "scope-gate", "scope.py")
MAXBODY = 4000
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")


def is_local(url):
    h = (urlparse(url).hostname or "").lower()
    return h in LOCAL_HOSTS or h.endswith(".localhost")


def _status_class(st):
    if not st:
        return "other"
    c = st // 100
    return "%dxx" % c if 1 <= c <= 5 else "other"


def scope_gate(url, scope, oos):
    if not os.path.exists(SCOPE_GATE):
        print("[!] scope-gate not found; refusing to proceed on a live target.", file=sys.stderr)
        return False
    cmd = [sys.executable, SCOPE_GATE, url]
    if scope: cmd += ["--scope", scope]
    if oos: cmd += ["--oos", oos]
    r = subprocess.run(cmd, capture_output=True, text=True)
    sys.stderr.write(r.stdout + r.stderr)
    return r.returncode == 0


def parse_headers(pairs):
    out = {}
    for p in pairs or []:
        if ":" not in p:
            print(f"[!] bad header {p!r} (need 'Name: Value')", file=sys.stderr); sys.exit(2)
        k, v = p.split(":", 1)
        out[k.strip()] = v.strip()
    return out


def send(url, method, headers, body, insecure):
    data = body.encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method.upper())
    for k, v in headers.items():
        if v is not None:
            req.add_header(k, v)
    ctx = ssl._create_unverified_context() if insecure else None
    try:
        with urllib.request.urlopen(req, timeout=25, context=ctx) as resp:
            return resp.status, resp.read(MAXBODY * 4).decode("utf-8", "replace"), None
    except urllib.error.HTTPError as e:
        return e.code, e.read(MAXBODY * 4).decode("utf-8", "replace"), None
    except Exception as e:
        return None, "", str(e)


def read_lines(path):
    if not os.path.isfile(path):
        return []
    with open(path, errors="replace") as f:
        return f.readlines()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True, help="victim-scoped resource that returns B's marker on success")
    ap.add_argument("--name", required=True, help="target name -> targets/<name>/evidence/")
    ap.add_argument("--label", required=True)
    ap.add_argument("--method", default="GET")
    ap.add_argument("--forged-header", action="append",
                    help="the FORGED / illegitimately-obtained credential header (repeatable)")
    ap.add_argument("--baseline-header", action="append",
                    help="optional control: a LEGIT but different attacker A credential (repeatable)")
    ap.add_argument("--extra-header", action="append", help="sent on ALL identities (e.g. traffic-ID)")
    ap.add_argument("--body", default=None)
    ap.add_argument("--content-type", default="application/json")
    ap.add_argument("--expect-marker", required=True, help="string uniquely identifying B's (victim) data")
    ap.add_argument("--oob-marker", help="optional: an OOB marker (reset-token exfil) to look for in the listener")
    ap.add_argument("--listener-log", help="OOB listener.log (default rig/verify/listener.log)")
    ap.add_argument("--scope"); ap.add_argument("--oos")
    ap.add_argument("--insecure", action="store_true", help="localhost/practice ONLY; ignored for public hosts")
    a = ap.parse_args()

    if not scope_gate(a.url, a.scope, a.oos):
        print("RED: scope gate did not confirm. Stop.", file=sys.stderr); sys.exit(2)

    log_path = a.listener_log or os.path.join(RIG, "verify", "listener.log")
    pre = read_lines(log_path) if a.oob_marker else []

    allow_insecure = a.insecure and is_local(a.url)
    extra = parse_headers(a.extra_header)
    base = dict(extra)
    if a.body is not None:
        base["Content-Type"] = a.content_type
    idents = [("forged", {**base, **parse_headers(a.forged_header)})]
    if a.baseline_header:
        idents.append(("baseline_A", {**base, **parse_headers(a.baseline_header)}))
    idents.append(("unauth", dict(base)))

    results = {}
    for who, hdrs in idents:
        st, bd, err = send(a.url, a.method, hdrs, a.body, allow_insecure)
        results[who] = {"status": st, "error": err, "body": bd[:MAXBODY],
                        "body_truncated": len(bd) > MAXBODY, "marker_present": a.expect_marker in bd}
        time.sleep(0.5)

    oob_hit, hit_line = False, None
    if a.oob_marker:
        time.sleep(1.0)
        new = read_lines(log_path)
        new = new[len(pre):] if len(new) >= len(pre) else new
        hit_line = next((ln.strip() for ln in new if a.oob_marker in ln), None)
        oob_hit = hit_line is not None

    F, U = results["forged"], results["unauth"]
    f_ok = (F["status"] or 0) < 400 and F["marker_present"]
    u_ok = (U["status"] or 0) < 400 and U["marker_present"]
    if u_ok:
        verdict = "BROKEN-AUTH (victim resource reachable with NO credential — worse than a forged-cred bypass)"
        passed = True
    elif f_ok:
        verdict = ("AUTH BYPASS CONFIRMED (forged/obtained credential reached the victim resource — "
                   "B's marker returned; unauthenticated could not)")
        passed = True
    elif oob_hit:
        verdict = "CONFIRMED credential/reset-token exfil (OOB marker %r fired to the listener)" % a.oob_marker
        passed = True
    elif (F["status"] or 0) < 400 and not F["marker_present"]:
        verdict = "NOT CONFIRMED (forged cred got 2xx but B's marker absent — likely re-scoped, not a bypass)"
        passed = False
    else:
        verdict = f"NOT CONFIRMED (forged cred status {F['status']}; try the reset / JWT / OAuth ladder)"
        passed = False

    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    outdir = os.path.join(WS, "targets", a.name, "evidence", f"{a.label}-{ts}")
    os.makedirs(outdir, exist_ok=True)
    bundle = {"tool": "prove-auth.py", "url": a.url, "method": a.method, "label": a.label,
              "target": a.name, "expect_marker": a.expect_marker, "utc": ts,
              "verdict": verdict, "pass": passed, "identities": results,
              "oob_marker": a.oob_marker, "oob_hit": oob_hit,
              "signal": {"oob_interaction": oob_hit, "status_class": _status_class(F["status"]),
                         "a_matches_unauth": (F.get("body") or "") == (U.get("body") or "")}}
    with open(os.path.join(outdir, "verdict.json"), "w") as f:
        json.dump(bundle, f, indent=2)
    if hit_line:
        with open(os.path.join(outdir, "listener-hit.txt"), "w") as f:
            f.write(hit_line + "\n")
    with open(os.path.join(outdir, "summary.md"), "w") as f:
        f.write(f"# Auth/ATO evidence — {a.label}\n\n**Verdict:** {verdict}\n\n"
                f"- URL: `{a.method} {a.url}`\n- marker: `{a.expect_marker}`\n\n"
                f"| identity | status | marker in body |\n|---|---|---|\n"
                + "".join(f"| {k} | {v['status']} | {v['marker_present']} |\n" for k, v in results.items())
                + (f"\n**OOB (reset-token exfil):** marker `{a.oob_marker}` hit = {oob_hit}\n" if a.oob_marker else "")
                + "\nNEXT: this proves the PRIMITIVE. The full takeover (log in as B via the obtained "
                  "credential/link) is a human relay captured as the §3.4 reproduce/chain bundle — "
                  "attach the 'logged in as B' screenshot pair. Chain it in to raise VRT to P1.\n")

    print(f"\n{verdict}\n-> bundle: {outdir}")
    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()
