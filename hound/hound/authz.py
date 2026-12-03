"""authz — differential access-control testing. The highest-paying bug class, judged with no model.

For each captured request where identity A names an object only A owns:
  1. replay it as A now (fresh baseline),
  2. replay it as every other identity B and with no credentials,
  3. a B/unauth response that is 2xx AND carries A's STRONG markers (A's own identity values: email,
     user id, name from /me-style responses, plus markers you set) is a candidate:
       BOLA         another account read A's object
       BROKEN-AUTH  no credentials read A's object
     2xx with near-identical content but no strong marker is SAME-RESPONSE: usually public data, flagged
     for a look, never a finding.
verify() then reruns it and runs a control: the actor fetching its OWN object on the same endpoint must
NOT show A's markers (otherwise the markers are page boilerplate or an echo).
"""
import json

from . import db, net, rank, shape
from .ingest import AUTH_HEADERS


def _strip_auth(headers, all_ids):
    drop = set(AUTH_HEADERS)
    for ident in all_ids.values():
        drop |= {k.lower() for k in (ident.get("headers") or {})}
    return {k: v for k, v in headers.items() if k.lower() not in drop}


def _as(headers, actor, all_ids):
    h = _strip_auth(headers, all_ids)
    if actor != "unauth":
        h.update(all_ids.get(actor, {}).get("headers") or {})
    return h


def strong_markers(base_leaves, owner, idx, user_markers):
    """A's identity values (from /me-style responses, plus markers you set) present in this response, minus
    anything another identity's fingerprint also has. Object ids are NOT markers: any response about an
    object contains its own id, so they would flag public data."""
    own = idx.get(owner, {})
    mine = own.get("fingerprint", set()) | own.get("authored", set()) | {m.lower() for m in user_markers}
    others = set()
    for who, e in idx.items():
        if who != owner:
            others |= e["fingerprint"] | e.get("authored", set())
    return {v for v in base_leaves if v in mine and v not in others}


def severity(kind, pii, template, write=False):
    path = template.split(" ", 2)[2]
    enumerable = "{int}" in path or "{email}" in path
    if write:
        return "P2", "cross-account write"
    if kind == "BROKEN-AUTH":
        return ("P2", "unauthenticated read of PII") if pii else ("P3", "unauthenticated read of account data")
    if pii and enumerable:
        return "P2", "cross-account read of PII, enumerable ids"
    if pii:
        return "P3", "cross-account read of PII, non-enumerable ids"
    if "{uuid}" in path and not enumerable:
        return "P4", "cross-account read, non-enumerable ids, no PII seen"
    return "P3", "cross-account read"


def transcript(method, url, headers, actor, resp, all_ids, cap=1500):
    """A request/response excerpt for the report. Credential values are replaced by a label."""
    cred = {k.lower() for v in all_ids.values() for k in (v.get("headers") or {})} | set(AUTH_HEADERS)
    lines = ["%s %s" % (method, url)]
    for k, v in sorted(headers.items()):
        if k.lower() in cred:
            v = "<%s's credentials>" % actor
        lines.append("%s: %s" % (k, v))
    if actor == "unauth":
        lines.append("(no credentials)")
    body = resp.get("body") or ""
    lines += ["", "HTTP %s" % resp.get("status"),
              body[:cap] + ("\n[... %d more bytes]" % (len(body) - cap) if len(body) > cap else "")]
    return "\n".join(lines)


def candidates(con, idx, all_ids, only=None, allow_write=()):
    """One representative request per (template, owner): A's latest 2xx call naming an A-only object."""
    seen, out = set(), []
    order = {e["template"]: i for i, e in enumerate(rank.endpoints(con))}
    for r in con.execute("SELECT * FROM requests WHERE identity IS NOT NULL AND identity != 'anon' "
                         "AND status BETWEEN 200 AND 299 ORDER BY id DESC"):
        if shape.is_static(r["url"]) or (only and only not in r["template"]):
            continue
        if not shape.is_read(r["method"], r["url"], r["req_body"]) and r["template"] not in allow_write:
            continue
        key = (r["template"], r["identity"])
        if key in seen:
            continue
        ids = [v for _w, _k, v, _kind in shape.request_ids(r["url"], r["req_body"])]
        if not any(shape.owned_by(idx, v) == [r["identity"]] for v in ids):
            continue
        seen.add(key)
        out.append(r)
    return sorted(out, key=lambda r: order.get(r["template"], 1e9))


def run(con, client, only=None, unauth=True, allow_write=(), on_event=None):
    all_ids = db.identities()
    idx = shape.build_index(con)
    emit = on_event or (lambda *a: None)
    actors = [n for n, v in all_ids.items() if v.get("headers")]
    results = []
    fails, wins, stale = {}, {}, set()
    for r in candidates(con, idx, all_ids, only, allow_write):
        owner = r["identity"]
        others = [a for a in actors if a != owner] + (["unauth"] if unauth else [])
        if not others:
            continue
        headers = json.loads(r["req_headers"] or "{}")
        body = r["req_body"] or None
        write = not shape.is_read(r["method"], r["url"], body)
        if owner in stale:
            continue
        try:
            base = client.send(r["method"], r["url"], _as(headers, owner, all_ids), body, allow_write=write)
        except net.Refused as e:
            emit("refused", r["template"], str(e))
            continue
        if not 200 <= base["status"] < 300:
            emit("skip", r["template"], "baseline as %s returned %s" % (owner, base["status"]))
            if base["status"] in (401, 403):
                fails[owner] = fails.get(owner, 0) + 1
                # endpoints that need no login still "work" with a dead token, so compare, don't require zero
                if fails[owner] >= 2 and fails[owner] >= wins.get(owner, 0):
                    stale.add(owner)
                    emit("expired", owner, "%s's credentials look expired (its own requests now get %s). "
                         "Re-capture a HAR or: hound id set %s --header 'Authorization: ...'"
                         % (owner, base["status"], owner))
            continue
        wins[owner] = wins.get(owner, 0) + 1
        bl = shape.leaves(base["body"])
        strong = strong_markers(bl, owner, idx, all_ids.get(owner, {}).get("markers") or [])
        for actor in others:
            try:
                resp = client.send(r["method"], r["url"], _as(headers, actor, all_ids), body, allow_write=write)
            except net.Refused as e:
                emit("refused", r["template"], str(e))
                break
            rl = shape.leaves(resp["body"])
            hit = sorted(strong & rl)
            sim = round(shape.similarity(bl, rl), 2)
            ok = 200 <= resp["status"] < 300
            if ok and hit:
                verdict = "BROKEN-AUTH" if actor == "unauth" else "BOLA"
            elif ok and sim >= 0.8:
                verdict = "SAME-RESPONSE"
            elif resp["status"] in (401, 403, 404):
                verdict = "DENIED"
            else:
                verdict = "DIFFERENT"
            detail = {"url": r["url"], "method": r["method"], "baseline_status": base["status"],
                      "status": resp["status"], "similarity": sim, "strong_markers": len(strong),
                      "markers_hit": hit[:10], "pii": shape.has_pii(set(hit)), "request_id": r["id"]}
            cur = con.execute("INSERT INTO tests (kind, template, request_id, owner, actor, verdict, detail, ts) "
                              "VALUES ('authz',?,?,?,?,?,?,?)",
                              (r["template"], r["id"], owner, actor, verdict, json.dumps(detail), db.now()))
            if verdict in ("BOLA", "BROKEN-AUTH"):
                sev, why = severity(verdict, detail["pii"], r["template"], write)
                ev = dict(detail, severity_rationale=why)
                con.execute("INSERT OR IGNORE INTO findings (test_id, kind, template, method, url, owner, actor, "
                            "status, severity, evidence, ts) VALUES (?,?,?,?,?,?,?,'candidate',?,?,?)",
                            (cur.lastrowid, verdict, r["template"], r["method"], r["url"], owner, actor, sev,
                             json.dumps(ev), db.now()))
            con.commit()
            results.append((r["template"], owner, actor, verdict, detail))
            emit(verdict, r["template"], "%s → as %s: %s (%d/%d markers, sim %.2f)"
                 % (owner, actor, resp["status"], len(hit), len(strong), sim))
        # id swap: the other account's OWN request on this endpoint, with one of its object ids replaced by
        # the owner's. Catches endpoints that check session context (a tenant/account param) but not the object.
        for actor in [a for a in others if a != "unauth"]:
            mine = con.execute("SELECT * FROM requests WHERE template=? AND identity=? AND status BETWEEN 200 AND 299 "
                               "ORDER BY id DESC LIMIT 1", (r["template"], actor)).fetchone()
            if not mine or not strong:
                continue
            a_ids = {(w, k): v for w, k, v, _kind in shape.request_ids(r["url"], r["req_body"])}
            tried = 0
            for w, k, v, _kind in shape.request_ids(mine["url"], mine["req_body"]):
                if (w, k) not in a_ids or a_ids[(w, k)] == v or tried >= 4:
                    continue
                if shape.owned_by(idx, a_ids[(w, k)]) != [owner]:
                    continue
                url, sbody = mine["url"], mine["req_body"] or None
                if w == "body":
                    sbody = shape.swap_body(mine["req_body"], k, v, a_ids[(w, k)])
                    if sbody is None:
                        continue
                else:
                    url = shape.swap(mine["url"], w, k, a_ids[(w, k)])
                if url == r["url"] and (sbody or None) == (r["req_body"] or None):
                    continue                      # identical to the plain replay above
                tried += 1
                mh = json.loads(mine["req_headers"] or "{}")
                try:
                    resp = client.send(mine["method"], url, _as(mh, actor, all_ids), sbody,
                                       allow_write=not shape.is_read(mine["method"], url, sbody))
                except net.Refused as e:
                    emit("refused", r["template"], str(e))
                    break
                hit = sorted(strong & shape.leaves(resp["body"]))
                ok = 200 <= resp["status"] < 300
                verdict = "BOLA" if ok and hit else "DENIED" if resp["status"] in (401, 403, 404) else "DIFFERENT"
                detail = {"url": url, "method": mine["method"], "baseline_status": base["status"],
                          "status": resp["status"], "strong_markers": len(strong), "markers_hit": hit[:10],
                          "pii": shape.has_pii(set(hit)), "request_id": r["id"], "swap": True,
                          "actor_request_id": mine["id"], "swapped": "%s %s" % (w, k), "swap_body": sbody}
                cur = con.execute("INSERT INTO tests (kind, template, request_id, owner, actor, verdict, detail, ts) "
                                  "VALUES ('authz-swap',?,?,?,?,?,?,?)",
                                  (r["template"], r["id"], owner, actor, verdict, json.dumps(detail), db.now()))
                if verdict == "BOLA":
                    sev, why = severity(verdict, detail["pii"], r["template"])
                    con.execute("INSERT OR IGNORE INTO findings (test_id, kind, template, method, url, owner, actor, "
                                "status, severity, evidence, ts) VALUES (?,?,?,?,?,?,?,'candidate',?,?,?)",
                                (cur.lastrowid, verdict, r["template"], mine["method"], url, owner, actor, sev,
                                 json.dumps(dict(detail, severity_rationale=why)), db.now()))
                con.commit()
                results.append((r["template"], owner, actor, verdict, detail))
                emit(verdict, r["template"], "as %s: own request, %s's id swapped into %s: %s (%d/%d markers)"
                     % (actor, owner, detail["swapped"], resp["status"], len(hit), len(strong)))
    db.event(con, "AUTHZ tested=%d findings=%d" % (len(results),
                                                   sum(1 for x in results if x[3] in ("BOLA", "BROKEN-AUTH"))))
    return results


def verify(con, client, fid, on_event=None):
    """Rerun twice, then the own-object control. Sets status confirmed / refuted / candidate (+ note)."""
    emit = on_event or (lambda *a: None)
    f = con.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
    if not f:
        raise LookupError("no finding %s" % fid)
    all_ids = db.identities()
    idx = shape.build_index(con)
    ev = json.loads(f["evidence"])
    r = con.execute("SELECT * FROM requests WHERE id=?", (ev["request_id"],)).fetchone()
    headers = json.loads(r["req_headers"] or "{}")
    write = not shape.is_read(r["method"], r["url"], r["req_body"])
    base = client.send(r["method"], r["url"], _as(headers, f["owner"], all_ids), r["req_body"] or None,
                       allow_write=write)
    strong = strong_markers(shape.leaves(base["body"]), f["owner"], idx,
                            all_ids.get(f["owner"], {}).get("markers") or [])
    if not 200 <= base["status"] < 300 or not strong:
        # the owner's own request failed (expired login, network): that proves nothing about the bug
        why = ("%s's own request returned %s — refresh %s's login (hound id), then verify again"
               % (f["owner"], base["status"] or base.get("error", "no response"), f["owner"])
               if not 200 <= base["status"] < 300 else
               "%s's response no longer contains its identity markers — re-capture %s, then verify again"
               % (f["owner"], f["owner"]))
        checks = [{"check": "owner baseline", "status": base["status"], "pass": None, "note": why}]
        ev["verify"] = {"ts": db.now(), "checks": checks}
        con.execute("UPDATE findings SET evidence=? WHERE id=?", (json.dumps(ev), fid))
        db.event(con, "VERIFY finding=%s -> candidate (owner baseline %s)" % (fid, base["status"]))
        con.commit()
        emit("verify", f["template"], why)
        return "candidate", checks
    checks = []
    proof = {}
    probe_url, probe_req, probe_body = r["url"], r, r["req_body"] or None
    if ev.get("swap"):
        probe_req = con.execute("SELECT * FROM requests WHERE id=?", (ev["actor_request_id"],)).fetchone()
        probe_url, probe_body = ev["url"], ev.get("swap_body") or probe_req["req_body"] or None
    ph = json.loads(probe_req["req_headers"] or "{}")
    for i in (1, 2):
        sent = _as(ph, f["actor"], all_ids)
        resp = client.send(probe_req["method"], probe_url, sent, probe_body, allow_write=write)
        if i == 1:
            proof["actor_request"] = transcript(probe_req["method"], probe_url, sent, f["actor"], resp, all_ids)
        hit = strong & shape.leaves(resp["body"])
        ok = 200 <= resp["status"] < 300 and bool(hit)
        checks.append({"check": "reproduce #%d" % i, "status": resp["status"], "markers": len(hit), "pass": ok})
        emit("verify", f["template"], "reproduce #%d as %s: %s, %d markers" % (i, f["actor"], resp["status"], len(hit)))
    # control: the actor's own object on this endpoint (for unauth: another identity's own object, no creds)
    ctl_owner = f["actor"] if f["actor"] != "unauth" else next(
        (n for n in all_ids if n != f["owner"]), None)
    ctl_req = con.execute("SELECT * FROM requests WHERE template=? AND identity=? AND status BETWEEN 200 AND 299 "
                          "ORDER BY id DESC LIMIT 1", (f["template"], ctl_owner)).fetchone() if ctl_owner else None
    if ctl_req is None:
        checks.append({"check": "control", "pass": None,
                       "note": "no request by %s to its own object on this endpoint — browse it as %s and "
                               "re-import, then verify again" % (ctl_owner or "a second identity", ctl_owner or "them")})
        status = "candidate"
    else:
        ch = json.loads(ctl_req["req_headers"] or "{}")
        resp = client.send(ctl_req["method"], ctl_req["url"], _as(ch, f["actor"], all_ids),
                           ctl_req["req_body"] or None,
                           allow_write=not shape.is_read(ctl_req["method"], ctl_req["url"], ctl_req["req_body"]))
        leak = strong & shape.leaves(resp["body"])
        proof["control_request"] = transcript(ctl_req["method"], ctl_req["url"], _as(ch, f["actor"], all_ids),
                                              f["actor"], resp, all_ids, cap=600)
        checks.append({"check": "control: %s fetching %s's own object" % (f["actor"], ctl_owner),
                       "url": ctl_req["url"],
                       "status": resp["status"], "owner_markers_in_control": len(leak), "pass": not leak})
        emit("verify", f["template"], "control (%s's own object as %s): %s, %d of the owner's markers"
             % (ctl_owner, f["actor"], resp["status"], len(leak)))
        repro_ok = all(c["pass"] for c in checks if c["check"].startswith("reproduce"))
        status = "confirmed" if repro_ok and not leak else "refuted"
    # every comparison already run on this endpoint (so "unauth not tested" is never wrongly claimed)
    others = [{"owner": t["owner"], "actor": t["actor"], "verdict": t["verdict"],
               "status": json.loads(t["detail"]).get("status")}
              for t in con.execute("SELECT owner, actor, verdict, detail FROM tests WHERE template=? "
                                   "ORDER BY id", (f["template"],))]
    # ids actually observed per account on this endpoint: evidence for (or against) enumerability
    seen = {}
    for q in con.execute("SELECT identity, url FROM requests WHERE template=?", (f["template"],)):
        for _w, _k, v, kind in shape.request_ids(q["url"]):
            seen.setdefault(q["identity"], set()).add("%s (%s)" % (v, kind))
    ev["verify"] = {"ts": db.now(), "checks": checks, "proof": proof, "all_tests_on_endpoint": others,
                    "observed_ids": {k: sorted(v) for k, v in seen.items()}}
    con.execute("UPDATE findings SET status=?, evidence=? WHERE id=?", (status, json.dumps(ev), fid))
    db.event(con, "VERIFY finding=%s -> %s" % (fid, status))
    con.commit()
    return status, checks
