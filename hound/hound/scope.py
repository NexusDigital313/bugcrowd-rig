"""scope — the gate every outgoing request passes. Fail closed: no scope file, no request."""
import ipaddress
import os
from urllib.parse import urlsplit

from . import db


def _lines(path):
    try:
        with open(path) as f:
            return [ln.strip().lower() for ln in f if ln.strip() and not ln.strip().startswith("#")]
    except OSError:
        return []


def _match(host, pat, path="/"):
    """host and (if the pattern has one) path prefix. 'acme.com/api/*' allows /api and /api/... only."""
    body = pat.split("://")[-1]
    hpart, _, ppart = body.partition("/")
    hpart = hpart.split(":")[0]
    if hpart.startswith("*."):
        hostok = host == hpart[2:] or host.endswith(hpart[1:])
    else:
        hostok = host == hpart
    if not hostok:
        return False
    prefix = "/" + ppart.rstrip("*").rstrip("/") if ppart.strip("*/") else ""
    return not prefix or path == prefix or path.startswith(prefix + "/")


def check(url, program=None):
    """(True, why) when the URL's host is in scope and not out of scope; else (False, why)."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.scheme not in ("http", "https") or not host:
        return False, "not an http(s) URL"
    d = db.pdir(program)
    scope = _lines(os.path.join(d, "scope.txt"))
    oos = _lines(os.path.join(d, "oos.txt"))
    if not scope:
        return False, "scope.txt is empty — nothing is in scope"
    path = (parts.path or "/").lower()
    for p in oos:
        if _match(host, p, path):
            return False, "out of scope (%s)" % p
    for p in scope:
        if _match(host, p, path):
            return True, "in scope (%s)" % p
    return False, "%s is not in scope.txt" % host


def is_loopback(url):
    host = urlsplit(url).hostname or ""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False
