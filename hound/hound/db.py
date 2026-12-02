"""db — the program workspace: one SQLite file per program, plus scope and identity files.

Layout under $HOUND_HOME (default ~/.hound):
  current                      name of the selected program
  programs/<name>/hound.db     traffic, endpoint map, tests, findings, outcomes, event log
  programs/<name>/scope.txt    in-scope hosts (one per line, *.example.com allowed)
  programs/<name>/oos.txt      out-of-scope hosts (wins over scope)
  programs/<name>/identities.json   test-account headers + markers (0600; never printed)
  programs/<name>/brief.md     optional: program rules / known issues, read by the pre-submit check
"""
import json
import os
import sqlite3
import time

HOME = os.environ.get("HOUND_HOME") or os.path.expanduser("~/.hound")

SCHEMA = """
CREATE TABLE IF NOT EXISTS requests (
  id INTEGER PRIMARY KEY, identity TEXT, method TEXT, url TEXT, host TEXT, path TEXT, query TEXT,
  req_headers TEXT, req_body TEXT, status INTEGER, resp_headers TEXT, resp_body TEXT,
  template TEXT, source TEXT, ts TEXT);
CREATE INDEX IF NOT EXISTS req_tpl ON requests(template);
CREATE INDEX IF NOT EXISTS req_id ON requests(identity);
CREATE TABLE IF NOT EXISTS snapshots (id INTEGER PRIMARY KEY, ts TEXT, label TEXT);
CREATE TABLE IF NOT EXISTS snapshot_items (snap INTEGER, kind TEXT, value TEXT);
CREATE TABLE IF NOT EXISTS js_files (url TEXT PRIMARY KEY, sha256 TEXT, ts TEXT, endpoints TEXT);
CREATE TABLE IF NOT EXISTS tests (
  id INTEGER PRIMARY KEY, kind TEXT, template TEXT, request_id INTEGER, owner TEXT, actor TEXT,
  verdict TEXT, detail TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY, test_id INTEGER, kind TEXT, template TEXT, method TEXT, url TEXT,
  owner TEXT, actor TEXT, status TEXT, severity TEXT, evidence TEXT, outcome TEXT, payout REAL,
  ts TEXT, UNIQUE(kind, template, actor));
CREATE TABLE IF NOT EXISTS events (ts TEXT, text TEXT);
CREATE TABLE IF NOT EXISTS imports (sha256 TEXT PRIMARY KEY, path TEXT, identity TEXT, ts TEXT);
"""


def programs_dir():
    return os.path.join(HOME, "programs")


def current():
    try:
        with open(os.path.join(HOME, "current")) as f:
            name = f.read().strip()
        return name if name and os.path.isdir(os.path.join(programs_dir(), name)) else None
    except OSError:
        return None


def set_current(name):
    os.makedirs(HOME, exist_ok=True)
    with open(os.path.join(HOME, "current"), "w") as f:
        f.write(name + "\n")


def pdir(name=None):
    name = name or current()
    if not name:
        raise SystemExit("no program selected — hound init <name>  or  hound use <name>")
    return os.path.join(programs_dir(), name)


def connect(name=None):
    path = os.path.join(pdir(name), "hound.db")
    con = sqlite3.connect(path)
    con.row_factory = sqlite3.Row
    con.executescript(SCHEMA)
    return con


def event(con, text):
    con.execute("INSERT INTO events VALUES (?, ?)", (now(), text))
    con.commit()


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


# ------------------------------------------------------------------ identities (secrets file)
def _id_path(name=None):
    return os.path.join(pdir(name), "identities.json")


def identities(name=None):
    try:
        with open(_id_path(name)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_identities(ids, name=None):
    path = _id_path(name)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(ids, f, indent=1)
    os.replace(tmp, path)
    os.chmod(path, 0o600)
