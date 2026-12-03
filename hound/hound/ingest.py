"""ingest — load captured traffic (HAR from a browser, Burp, or `mitmdump --set hardump=x.har`).

Each file is imported AS one identity (the test account that produced it). Auth headers seen in the
file are offered as that identity's credentials (saved 0600, never printed).
"""
import base64
import json

from . import db, scope, shape

AUTH_HEADERS = ("authorization", "cookie", "x-api-key", "x-auth-token", "x-access-token", "x-csrf-token",
                "x-xsrf-token", "x-session-token")


def _hdrs(lst):
    return {h["name"]: h["value"] for h in lst or [] if not h["name"].startswith(":")}


def _body(content):
    if not content:
        return ""
    text = content.get("text") or ""
    if content.get("encoding") == "base64":
        try:
            text = base64.b64decode(text).decode("utf-8", "replace")
        except (ValueError, TypeError):
            text = ""
    return text[:65536]


def import_har(path, identity, keep_oos=False):
    with open(path) as f:
        har = json.load(f)
    entries = har.get("log", {}).get("entries", [])
    con = db.connect()
    kept = skipped = 0
    creds = {}
    for e in entries:
        req, resp = e.get("request", {}), e.get("response", {})
        url = req.get("url", "")
        ok, _why = scope.check(url)
        if not ok and not keep_oos:
            skipped += 1
            continue
        rh = _hdrs(req.get("headers"))
        for k, v in rh.items():
            if k.lower() in AUTH_HEADERS:
                creds[k] = v                        # latest wins
        method = req.get("method", "GET").upper()
        body = (req.get("postData") or {}).get("text") or ""
        tpl = shape.template(method, url, body)
        from urllib.parse import urlsplit
        p = urlsplit(url)
        con.execute("INSERT INTO requests (identity, method, url, host, path, query, req_headers, req_body, "
                    "status, resp_headers, resp_body, template, source, ts) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (identity, method, url, (p.hostname or "").lower(), p.path, p.query, json.dumps(rh), body,
                     int(resp.get("status") or 0), json.dumps(_hdrs(resp.get("headers"))),
                     _body(resp.get("content")), tpl, path, e.get("startedDateTime") or db.now()))
        kept += 1
    con.commit()
    if identity != "anon":
        ids = db.identities()
        cur = ids.setdefault(identity, {"headers": {}, "markers": []})
        if creds:                                   # the newest capture is the freshest login
            cur["headers"] = creds
            cur.pop("pinned", None)
        db.save_identities(ids)
    db.event(con, "IMPORT %s as=%s kept=%d skipped_oos=%d auth_headers=%s"
             % (path, identity, kept, skipped, ",".join(sorted(creds)) or "-"))
    return kept, skipped, sorted(creds)
