"""shape — turn raw traffic into a map: endpoint templates, object ids, who owns what, markers.

Everything here is deterministic. The map is what the tests run on and what ranking reads.
"""
import json
import re
from urllib.parse import parse_qsl, urlsplit

_INT = re.compile(r"^\d+$")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_HEX = re.compile(r"^[0-9a-f]{8,}$", re.I)
_TOKEN = re.compile(r"^(?=.*\d)(?=.*[A-Za-z])[A-Za-z0-9_\-]{16,}$")
_EMAIL = re.compile(r"^[^@\s/]+@[^@\s/]+\.[a-z]{2,}$", re.I)
EMAIL_IN = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
ID_KEY = re.compile(r"(^id$|_id$|Id$|^uuid$|_uuid$|Uuid$|^guid$)")
STATIC = re.compile(r"\.(js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map|webp|mp4)$", re.I)
NOISE = {"true", "false", "null", "none", "ok", "success", "error", "active", "pending", "enabled", "disabled"}


def seg_kind(seg):
    if _INT.match(seg):
        return "int"
    if _UUID.match(seg):
        return "uuid"
    if _EMAIL.match(seg):
        return "email"
    if _HEX.match(seg):
        return "hex"
    if _TOKEN.match(seg):
        return "token"
    return None


def template(method, url, body=None):
    """'GET api.x.com /users/{int}/orders' — the endpoint, with object ids abstracted. A GraphQL call is
    one endpoint per operation: 'POST api.x.com /graphql {query GetUser}'."""
    p = urlsplit(url)
    segs = [s for s in p.path.split("/") if s]
    out = []
    for s in segs:
        k = seg_kind(s)
        out.append("{%s}" % k if k else s)
    t = "%s %s /%s" % (method.upper(), (p.hostname or "").lower(), "/".join(out))
    op = gql_op(url, body)
    if not op:
        q = dict(parse_qsl(p.query))
        if "query" in q:
            op = gql_op(url, json.dumps({"query": q["query"], "operationName": q.get("operationName")}))
    if op:
        t += " {%s %s}" % op
    return t


_GQL_HEAD = re.compile(r"^\s*(query|mutation|subscription)?\s*([A-Za-z_][A-Za-z0-9_]*)?", re.S)


def _gql_body(body):
    try:
        d = json.loads(body) if body else None
    except (ValueError, TypeError):
        return None
    return d if isinstance(d, dict) and ("query" in d or "operationName" in d) else None


def gql_op(url, body):
    """(type, name) for a GraphQL request body, else None. type is query / mutation / subscription /
    unknown (persisted query with no query text)."""
    d = _gql_body(body)
    if d is None:
        return None
    q = d.get("query")
    if not isinstance(q, str):
        return ("unknown", d.get("operationName") or "anonymous")
    q = re.sub(r"#[^\n]*", "", q)
    m = _GQL_HEAD.match(q)
    kind = (m.group(1) if m and m.group(1) else "query" if q.lstrip().startswith("{") else "unknown")
    name = d.get("operationName") or (m.group(2) if m and m.group(1) else None) or "anonymous"
    return (kind, name)


def is_read(method, url, body=None):
    """Safe to replay: GET/HEAD/OPTIONS, or a GraphQL POST whose text is a query (never a mutation, never
    a persisted query we cannot read)."""
    method = (method or "").upper()
    if method in ("GET", "HEAD", "OPTIONS"):
        q = dict(parse_qsl(urlsplit(url).query))
        if "query" in q or "extensions" in q:     # GraphQL over GET: only a readable query is a read
            op = gql_op(url, json.dumps({"query": q["query"]}) if "query" in q else '{"operationName": "x"}')
            return bool(op) and op[0] == "query" and "mutation" not in q.get("query", "")
        return True
    op = gql_op(url, body) if method == "POST" else None
    return bool(op) and op[0] == "query" and "mutation" not in _gql_body(body).get("query", "")


def swap_body(body, key, old, new):
    """JSON body with every value under `key` equal to `old` replaced by `new` (type kept for ints)."""
    try:
        obj = json.loads(body)
    except (ValueError, TypeError):
        return None
    hit = [False]

    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if k == key and not isinstance(v, (dict, list)) and str(v) == old:
                    o[k] = int(new) if isinstance(v, int) and str(new).isdigit() else new
                    hit[0] = True
                else:
                    walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(obj)
    return json.dumps(obj) if hit[0] else None


def is_static(url):
    return bool(STATIC.search(urlsplit(url).path))


def request_ids(url, body=None):
    """Object-id values a request names: id-like path segments, id-ish query params, id keys in a JSON body.
    Returns [(where, key, value, kind)]."""
    p = urlsplit(url)
    out = []
    for i, s in enumerate([s for s in p.path.split("/") if s]):
        k = seg_kind(s)
        if k:
            out.append(("path", i, s, k))
    for key, val in parse_qsl(p.query, keep_blank_values=False):
        k = seg_kind(val)
        if k or ID_KEY.search(key):
            out.append(("query", key, val, k or "param"))
    for key, val in _json_items(body):
        if ID_KEY.search(key) and isinstance(val, (str, int)) and not isinstance(val, bool):
            out.append(("body", key, str(val), seg_kind(str(val)) or "param"))
    return out


def _json_items(text):
    if not text:
        return []
    try:
        obj = json.loads(text)
    except (ValueError, TypeError):
        return []
    out = []

    def walk(o, key=""):
        if isinstance(o, dict):
            for k, v in o.items():
                walk(v, k)
        elif isinstance(o, list):
            for v in o:
                walk(v, key)
        else:
            out.append((key, o))
    walk(obj)
    return out


def leaves(text):
    """Distinctive values in a response: JSON leaf strings/numbers, plus emails anywhere. Lowercased strings."""
    vals = set()
    items = _json_items(text)
    if items:
        for _k, v in items:
            if isinstance(v, bool) or v is None:
                continue
            s = str(v).strip()
            if isinstance(v, (int, float)):
                if len(s) >= 3:
                    vals.add(s)
            elif 4 <= len(s) <= 200 and s.lower() not in NOISE:
                vals.add(s.lower())
    for m in EMAIL_IN.findall(text or ""):
        vals.add(m.lower())
    return vals


def response_ids(text):
    """Id values a response hands out (values of id-like keys)."""
    return {str(v) for k, v in _json_items(text) if ID_KEY.search(k) and isinstance(v, (str, int))
            and not isinstance(v, bool)}


def similarity(a, b):
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def has_pii(values):
    return any(EMAIL_IN.fullmatch(v) or re.fullmatch(r"\+?\d[\d \-]{8,}\d", v) for v in values)


# ------------------------------------------------------------------ ownership + fingerprints
def build_index(con):
    """Per identity: the id values in its traffic, its corpus of response values, and its fingerprint
    (values from responses to id-less 'who am I' endpoints such as /me, /profile, /account)."""
    idx = {}
    for r in con.execute("SELECT identity, method, url, req_body, resp_body, template FROM requests"):
        who = r["identity"] or "anon"
        e = idx.setdefault(who, {"ids": set(), "corpus": set(), "fingerprint": set(), "authored": set()})
        if r["method"] not in ("GET", "HEAD", "OPTIONS"):
            e["authored"] |= authored(r["req_body"])
        for _w, _k, v, _kind in request_ids(r["url"], r["req_body"]):
            e["ids"].add(v)
        e["ids"] |= response_ids(r["resp_body"])
        lv = leaves(r["resp_body"])
        e["corpus"] |= lv
        if not any("{" in s for s in r["template"].split(" ", 2)[2].split("/")) and \
                re.search(r"/(me|self|profile|account|user|whoami|session)(/|$)", r["template"], re.I):
            e["fingerprint"] |= lv
    return idx


def authored(body):
    """Content an account wrote: free-text values it submitted (JSON leaves or form fields), 6+ chars, not
    ids. If it shows up in another account's response, that account is reading this account's data."""
    if not body:
        return set()
    vals = {v for v in leaves(body) if len(v) >= 6 and not v.isdigit() and not seg_kind(v)}
    if not vals and "=" in body:
        vals = {v.lower() for _k, v in parse_qsl(body) if len(v) >= 6 and not v.isdigit() and not seg_kind(v)}
    return vals


def swap(url, where, key, value):
    """url with one id position (path index or query key) replaced by value."""
    from urllib.parse import urlencode, urlunsplit
    p = urlsplit(url)
    if where == "path":
        segs = [x for x in p.path.split("/") if x]
        segs[key] = value
        return urlunsplit((p.scheme, p.netloc, "/" + "/".join(segs), p.query, p.fragment))
    q = [(k, value if k == key else v) for k, v in parse_qsl(p.query, keep_blank_values=True)]
    return urlunsplit((p.scheme, p.netloc, p.path, urlencode(q), p.fragment))


def owned_by(idx, value):
    return sorted(w for w, e in idx.items() if value in e["ids"])
