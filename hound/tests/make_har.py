#!/usr/bin/env python3
"""Browse the mock API as alice and as bob and write one HAR per account (what DevTools would save)."""
import json
import sys
import urllib.error
import urllib.request

port, out = sys.argv[1], sys.argv[2]
base = "http://127.0.0.1:%s" % port
NOTE = {"alice": "3f1c2a9e-1111-4c4c-9a9a-000000000001", "bob": "3f1c2a9e-2222-4c4c-9a9a-000000000002"}
PATHS = {
    "alice": ["/api/me", "/api/users/1001", "/api/orders/5001", "/api/invoices/7001", "/api/public/products/300",
              "/api/notes/" + NOTE["alice"], "/api/teams/8001", "/static/app.js"],
    "bob": ["/api/me", "/api/users/1002", "/api/orders/5002", "/api/invoices/7002", "/api/notes/" + NOTE["bob"],
            "/api/teams/8002"],
}


DOCS = {"alice": ("Q3 salary plan for team Kestrel-7731", 9001, 1001),
        "bob": ("Roadmap draft Heron-5512", 9002, 1002)}


def entry(url, headers, status, body, ctype, method="GET", post=None):
    req = {"method": method, "url": url, "headers": [{"name": k, "value": v} for k, v in headers.items()]}
    if post is not None:
        req["postData"] = {"mimeType": "application/json", "text": post}
    return {"startedDateTime": "2026-12-02T10:00:00Z", "request": req,
            "response": {"status": status, "headers": [{"name": "Content-Type", "value": ctype}],
                         "content": {"mimeType": ctype, "text": body}}}


for who, paths in PATHS.items():
    h = {"Authorization": "Bearer tok-" + who, "Accept": "application/json"}
    entries = []
    title, doc, uid = DOCS[who]
    post = json.dumps({"title": title})
    r = urllib.request.urlopen(urllib.request.Request(base + "/api/docs", data=post.encode(), method="POST",
                                                      headers=dict(h, **{"Content-Type": "application/json"})))
    entries.append(entry(base + "/api/docs", h, r.status, r.read().decode(), "application/json", "POST", post))
    paths = paths + ["/api/docs/%d?account=%d" % (doc, uid)]
    gql = [json.dumps({"operationName": "GetUser", "variables": {"userId": uid},
                       "query": "query GetUser($userId: Int!) { user(id: $userId) { id email name } }"})]
    if who == "alice":
        gql.append(json.dumps({"operationName": "UpdateBio", "variables": {"bio": "Kestrel fan"},
                               "query": "mutation UpdateBio($bio: String!) { updateBio(bio: $bio) { ok } }"}))
    for g in gql:
        r = urllib.request.urlopen(urllib.request.Request(base + "/graphql", data=g.encode(), method="POST",
                                                          headers=dict(h, **{"Content-Type": "application/json"})))
        entries.append(entry(base + "/graphql", h, r.status, r.read().decode(), "application/json", "POST", g))
    for p in paths:
        req = urllib.request.Request(base + p, headers=h)
        try:
            r = urllib.request.urlopen(req)
            status, body, ct = r.status, r.read().decode(), r.headers.get("Content-Type", "")
        except urllib.error.HTTPError as e:
            status, body, ct = e.code, e.read().decode(), e.headers.get("Content-Type", "")
        entries.append(entry(base + p, h, status, body, ct))
    entries.append(entry("https://cdn.thirdparty.test/lib.js", {}, 200, "x()", "application/javascript"))
    with open("%s/%s.har" % (out, who), "w") as f:
        json.dump({"log": {"version": "1.2", "entries": entries}}, f)
