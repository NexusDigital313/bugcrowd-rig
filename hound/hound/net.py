"""net — the only way hound sends a request. Scope-gated, rate-limited, capped, no redirects followed.

Safe methods only unless the caller passes allow_write=True (state-changing requests are opt-in per
endpoint, see `hound allow-write`). Response bodies are kept to 64 KB.
"""
import os
import ssl
import time
import urllib.error
import urllib.request

from . import scope, shape

RATE = float(os.environ.get("HOUND_RATE", "2"))           # requests per second, per run
CAP = int(os.environ.get("HOUND_CAP", "300"))             # requests per run
SAFE = {"GET", "HEAD", "OPTIONS"}
# never replayed: transport headers, and cache validators that turn a replay into an empty 304
DROP = {"content-length", "host", "accept-encoding", "connection", "if-none-match", "if-modified-since", "if-match",
        "if-unmodified-since", "if-range", "range"}
UA = os.environ.get("HOUND_UA", "hound/0.1 (authorized security testing)")


class Refused(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Client:
    def __init__(self, rate=RATE, cap=CAP):
        self.gap = 1.0 / rate if rate > 0 else 0
        self.cap = cap
        self.sent = 0
        self._last = 0.0

    def send(self, method, url, headers=None, body=None, allow_write=False, timeout=15):
        method = method.upper()
        ok, why = scope.check(url)
        if not ok:
            raise Refused("scope: " + why)
        if not shape.is_read(method, url, body) and not allow_write:
            raise Refused("%s is state-changing; not allowed for this endpoint (hound allow-write)" % method)
        if self.sent >= self.cap:
            raise Refused("request cap reached (%d this run; HOUND_CAP)" % self.cap)
        wait = self._last + self.gap - time.time()
        if wait > 0:
            time.sleep(wait)
        self._last = time.time()
        self.sent += 1
        h = {k: v for k, v in (headers or {}).items() if k.lower() not in DROP}
        h.setdefault("User-Agent", UA)
        data = body.encode() if isinstance(body, str) and body else None
        req = urllib.request.Request(url, data=data, method=method, headers=h)
        ctx = ssl._create_unverified_context() if scope.is_loopback(url) else ssl.create_default_context()
        opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ctx))
        t0 = time.time()
        try:
            r = opener.open(req, timeout=timeout)
            status, rh, raw = r.status, dict(r.headers), r.read(65536)
        except urllib.error.HTTPError as e:
            status, rh, raw = e.code, dict(e.headers or {}), (e.read(65536) if e.fp else b"")
        except (urllib.error.URLError, OSError) as e:
            return {"status": 0, "headers": {}, "body": "", "error": str(e)[:200], "ms": 0}
        return {"status": status, "headers": rh, "body": raw.decode("utf-8", "replace"),
                "ms": int((time.time() - t0) * 1000)}
