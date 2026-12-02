#!/usr/bin/env python3
"""A deliberately buggy two-user API for hound's selftest. Prints its port, then serves.

  /api/me                     caller's profile (the identity fingerprint)
  /api/users/<id>             BOLA: any logged-in user reads any profile
  /api/orders/<id>            safe: owner check (403)
  /api/invoices/<id>          BROKEN-AUTH: no login needed
  /api/public/products/<id>   public catalog (must NOT be flagged)
  /api/notes/<uuid>           BOLA on non-enumerable ids, no PII (low severity)
  /api/teams/<id>             trap: every team page shows alice as support contact -> the control refutes it
  /static/app.js              endpoints in JS; content switches with the APPJS_VERSION file
"""
import http.server
import json
import os
import socketserver
import sys

USERS = {"tok-alice": {"id": 1001, "email": "alice@example.test", "name": "Alice Anders"},
         "tok-bob": {"id": 1002, "email": "bob@example.test", "name": "Bob Baker"}}
BY_ID = {u["id"]: u for u in USERS.values()}
ORDERS = {5001: 1001, 5002: 1002}
INVOICES = {7001: 1001, 7002: 1002}
NOTES = {"3f1c2a9e-1111-4c4c-9a9a-000000000001": 1001, "3f1c2a9e-2222-4c4c-9a9a-000000000002": 1002}
TEAMS = {8001: "Alice's team", 8002: "Bob's team"}
VERSION_FILE = sys.argv[1] if len(sys.argv) > 1 else None


class H(http.server.BaseHTTPRequestHandler):
    def _send(self, code, obj, ctype="application/json"):
        body = obj if isinstance(obj, str) else json.dumps(obj)
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        tok = (self.headers.get("Authorization") or "").replace("Bearer ", "")
        me = USERS.get(tok)
        parts = [p for p in self.path.split("?")[0].split("/") if p]
        if self.path.startswith("/static/app.js"):
            v = open(VERSION_FILE).read().strip() if VERSION_FILE and os.path.exists(VERSION_FILE) else "1"
            js = 'fetch("/api/users/"+id);fetch("/api/orders/"+o);'
            if v == "2":
                js += 'fetch(`/api/v2/export/${uid}`);fetch("/api/internal/flags");'
            return self._send(200, js, "application/javascript")
        if parts[:2] == ["api", "public"]:
            return self._send(200, {"id": int(parts[3]), "name": "Blue Widget", "price": "9.99"})
        if parts[:2] == ["api", "invoices"]:
            i = int(parts[2])
            if i not in INVOICES:
                return self._send(404, {"error": "not found"})
            return self._send(200, {"id": i, "billed_to": BY_ID[INVOICES[i]]["email"], "amount": "99.00"})
        if not me:
            return self._send(401, {"error": "login required"})
        if parts == ["api", "me"]:
            return self._send(200, me)
        if parts[:2] == ["api", "users"]:
            u = BY_ID.get(int(parts[2]))
            return self._send(200, u) if u else self._send(404, {"error": "not found"})
        if parts[:2] == ["api", "orders"]:
            i = int(parts[2])
            if ORDERS.get(i) != me["id"]:
                return self._send(403, {"error": "forbidden"})
            return self._send(200, {"id": i, "owner": me["email"], "total": "42.00"})
        if parts[:2] == ["api", "notes"]:
            owner = NOTES.get(parts[2])
            if not owner:
                return self._send(404, {"error": "not found"})
            return self._send(200, {"id": parts[2], "owner_name": BY_ID[owner]["name"], "text": "remember the milk"})
        if parts[:2] == ["api", "teams"]:
            i = int(parts[2])
            return self._send(200, {"id": i, "name": TEAMS.get(i, "?"), "support_contact": "alice@example.test"})
        return self._send(404, {"error": "no route"})

    def log_message(self, *a):
        pass


with socketserver.TCPServer(("127.0.0.1", 0), H) as s:
    print(s.server_address[1], flush=True)
    s.serve_forever()
