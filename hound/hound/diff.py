"""diff — hunt what changed. Snapshots of the endpoint map, and endpoints mined from in-scope JavaScript.

New code is where the unreported bugs are. `hound snap` freezes the current map; `hound js` refetches the
JavaScript seen in traffic and pulls endpoint strings out of it; `hound diff` lists what is new since the
last snapshot. New templates also get a ranking boost.
"""
import hashlib
import json
import re
from urllib.parse import urljoin, urlsplit

from . import db, net, scope, shape

ENDPOINT = re.compile(r"""["'`]((?:https?://[A-Za-z0-9.\-]+)?/(?:api|v\d+|graphql|rest|internal|admin|"""
                      r"""gateway|svc|service|backend|auth|oauth|account|user)[A-Za-z0-9_\-/{}.:$%]*)["'`]""")


def current_items(con):
    items = {("template", r["template"]) for r in con.execute("SELECT DISTINCT template FROM requests")
             if not shape.is_static(r["template"].split(" ", 2)[2])}
    for r in con.execute("SELECT endpoints FROM js_files"):
        for e in json.loads(r["endpoints"] or "[]"):
            items.add(("js", e))
    return items


def snapshot(con, label=""):
    cur = con.execute("INSERT INTO snapshots (ts, label) VALUES (?, ?)", (db.now(), label))
    sid = cur.lastrowid
    items = current_items(con)
    con.executemany("INSERT INTO snapshot_items VALUES (?, ?, ?)", [(sid, k, v) for k, v in items])
    db.event(con, "SNAP id=%d items=%d label=%s" % (sid, len(items), label))
    con.commit()
    return sid, len(items)


def new_since_last(con):
    last = con.execute("SELECT id FROM snapshots ORDER BY id DESC LIMIT 1").fetchone()
    if not last:
        return None, []
    old = {(r["kind"], r["value"]) for r in con.execute("SELECT kind, value FROM snapshot_items WHERE snap=?",
                                                          (last["id"],))}
    return last["id"], sorted(current_items(con) - old)


def new_templates(con):
    _sid, items = new_since_last(con)
    return {v for k, v in items if k == "template"}


def js_refresh(con, client, on_event=None):
    """Refetch every in-scope .js URL seen in traffic; extract endpoints; report what changed per file."""
    emit = on_event or (lambda *a: None)
    urls = sorted({r["url"].split("#")[0] for r in con.execute("SELECT url FROM requests")
                   if urlsplit(r["url"]).path.endswith(".js")})
    changed = []
    for u in urls:
        if not scope.check(u)[0]:
            continue
        try:
            resp = client.send("GET", u)
        except net.Refused as e:
            emit("refused", u, str(e))
            continue
        if resp["status"] != 200:
            continue
        sha = hashlib.sha256(resp["body"].encode()).hexdigest()
        eps = sorted({_norm(u, m) for m in ENDPOINT.findall(resp["body"])})
        prev = con.execute("SELECT sha256, endpoints FROM js_files WHERE url=?", (u,)).fetchone()
        old = set(json.loads(prev["endpoints"])) if prev else set()
        added = [e for e in eps if e not in old]
        con.execute("INSERT OR REPLACE INTO js_files VALUES (?, ?, ?, ?)", (u, sha, db.now(), json.dumps(eps)))
        if not prev or prev["sha256"] != sha:
            changed.append((u, len(eps), added if prev else []))
            emit("js", u, "%d endpoints%s" % (len(eps), (", %d new" % len(added)) if prev else " (first fetch)"))
    con.commit()
    db.event(con, "JS files=%d changed=%d" % (len(urls), len(changed)))
    return changed


def _norm(base, s):
    s = s.split("?")[0]
    full = urljoin(base, s) if s.startswith("/") else s
    p = urlsplit(full)
    segs = []
    for seg in [x for x in p.path.split("/") if x]:
        if seg.startswith(("$", "{", ":")) or "${" in seg:
            segs.append("{var}")
        else:
            k = shape.seg_kind(seg)
            segs.append("{%s}" % k if k else seg)
    return "%s /%s" % ((p.hostname or "").lower(), "/".join(segs))
