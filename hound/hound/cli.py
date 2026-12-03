"""hound — find access-control bugs from your own traffic, hunt what changed, learn from triage.

  hound init <program> --scope HOST [--scope HOST ...] [--oos HOST ...]
  hound setup                            install/check everything, asking before each step
  hound capture <account> · hound apk <package>   android: record traffic · copy an app to the emulator
  hound hunt [folder]                    the whole loop: import new alice.har/bob.har, test, verify
  hound use <program>                    select a program
  hound import <file.har> --as <account> traffic captured while logged in as that test account
  hound id [list | set <account> --header 'K: V' --marker VALUE]
  hound map [--new]                      endpoints ranked by expected payout
  hound authz [--only TEXT] [--no-unauth] replay as every other account + no creds; flag leaks
  hound findings                         candidates / confirmed / refuted / reported
  hound gaps                             what to browse next, as which account
  hound verify <id|all>                  rerun twice + own-object control
  hound report <id>                      draft + pre-submit check (the only model calls)
  hound outcome <id> <accepted|duplicate|na|informative|downgraded|won't-fix> [--payout N]
  hound js | hound snap [label] | hound diff   change radar
  hound stats | hound log | hound status | hound   (console)
"""
import argparse
import json
import os
import shlex
import sys

from . import authz, db, diff, net, rank, report, scope, shape, ui
from . import ingest as ING


def _con():
    return db.connect()


def cmd_init(a):
    d = os.path.join(db.programs_dir(), a.program)
    os.makedirs(d, exist_ok=True)
    for name, vals in (("scope.txt", a.scope), ("oos.txt", a.oos)):
        p = os.path.join(d, name)
        if vals or not os.path.exists(p):
            with open(p, "a") as f:
                for v in vals or []:
                    f.write(v + "\n")
    db.set_current(a.program)
    db.connect().close()
    ui.setting("PROGRAM", a.program)
    ui.setting("SCOPE", ", ".join(a.scope) if a.scope else "(empty — edit %s)" % os.path.join(d, "scope.txt"))
    ui.info("next: capture traffic per test account (browser DevTools → Save as HAR, or "
            "mitmdump --set hardump=alice.har), then: hound import alice.har --as alice")


def cmd_use(a):
    if not os.path.isdir(os.path.join(db.programs_dir(), a.program)):
        ui.err("no program %s (hound init)" % a.program)
        sys.exit(2)
    db.set_current(a.program)
    ui.setting("PROGRAM", a.program)


def cmd_import(a):
    a.as_ = check_account(a.as_) if a.as_ != "anon" else a.as_
    kept, skipped, creds = ING.import_har(a.file, a.as_)
    ui.good("%d requests imported as %s" % (kept, ui.c("bold", a.as_)))
    if skipped:
        ui.warn("%d out-of-scope requests skipped" % skipped)
    if creds:
        ui.info("login for %s updated from the capture: %s (stored 0600, never printed)"
                % (a.as_, ", ".join(creds)))
    elif a.as_ != "anon":
        ui.warn("no auth headers found for %s — set them: hound id set %s --header 'Authorization: ...'"
                % (a.as_, a.as_))


def cmd_id(a):
    ids = db.identities()
    if a.action == "set":
        cur = ids.setdefault(a.name, {"headers": {}, "markers": []})
        for h in a.header or []:
            k, _, v = h.partition(":")
            cur["headers"][k.strip()] = v.strip()
            cur["pinned"] = True
        for m in a.marker or []:
            if m not in cur["markers"]:
                cur["markers"].append(m)
        db.save_identities(ids)
        ui.setting("ACCOUNT", a.name)
    ui.section("Accounts")
    ui.table(["Name", "Auth headers", "Markers"],
             [[n, ", ".join(sorted(v.get("headers") or {})) or ui.c("yellow", "none"), len(v.get("markers") or [])]
              for n, v in sorted(ids.items())])


def cmd_map(a):
    con = _con()
    new = diff.new_templates(con)
    eps = rank.endpoints(con, new)
    if a.new:
        eps = [e for e in eps if e["template"] in new]
    ui.section("Endpoints by expected value")
    ui.table(["Score", "Endpoint", "Seen as", "Why"],
             [[ui.c("bold", e["score"]), e["template"] + (ui.c("cyan", "  NEW") if e["template"] in new else ""),
               ",".join(e["identities"]), " ".join(e["why"])] for e in eps[: a.limit]])
    ui.info("%d endpoints · %d new since last snap" % (len(eps), len(new)))


def _client(a):
    return net.Client(rate=getattr(a, "rate", None) or net.RATE)


def _emit(kind, where, msg):
    if kind in ("BOLA", "BROKEN-AUTH"):
        ui.good("%s  %s  %s" % (ui.verdict(kind), where, msg))
    elif kind == "SAME-RESPONSE":
        ui.warn("%s  %s  %s" % (ui.verdict(kind), where, msg))
    elif kind == "expired":
        ui.warn(msg)
    elif kind in ("refused", "skip"):
        ui.bad("%s  %s" % (where, msg))
    elif kind in ("DENIED", "DIFFERENT"):
        print(ui.c("dim", "[*] %-13s %s  %s" % (kind, where, msg)))
    else:
        ui.info("%s  %s" % (where, msg))


def cmd_authz(a):
    con = _con()
    ids = db.identities()
    with_creds = [n for n, v in ids.items() if v.get("headers")]
    if not with_creds:
        ui.err("no account has credentials — import a HAR per account (hound import x.har --as alice)")
        sys.exit(2)
    if len(with_creds) < 2:
        ui.warn("only one account (%s): testing no-credential access only. Import a second account for "
                "cross-account (BOLA) tests." % with_creds[0])
    allow = set(json.load(open(_aw_path())) if os.path.exists(_aw_path()) else [])
    ui.info("differential authz · accounts %s · rate %.1f/s · cap %d requests"
            % (", ".join(with_creds), net.RATE, net.CAP))
    client = _client(a)
    res = authz.run(con, client, only=a.only, unauth=not a.no_unauth, allow_write=allow, on_event=_emit)
    found = [x for x in res if x[3] in ("BOLA", "BROKEN-AUTH")]
    print()
    ui.info("%d comparisons · %d requests sent" % (len(res), client.sent))
    (ui.good if found else ui.info)("%d candidate%s → hound verify all" % (len(found), "" if len(found) == 1 else "s"))


def _aw_path():
    return os.path.join(db.pdir(), "allow_write.json")


def cmd_allow_write(a):
    p = _aw_path()
    cur = set(json.load(open(p))) if os.path.exists(p) else set()
    cur.add(a.template)
    with open(p, "w") as f:
        json.dump(sorted(cur), f, indent=1)
    ui.warn("state-changing replays allowed on: %s — only against objects your own test accounts own" % a.template)


def cmd_gaps(a):
    """What to browse next, as whom: the tests that cannot run yet and the endpoints never seen."""
    con = _con()
    ids = db.identities()
    accts = sorted(n for n, v in ids.items() if v.get("headers"))
    idx = shape.build_index(con)
    seen = {}
    for r in con.execute("SELECT template, identity, url, req_body FROM requests WHERE status BETWEEN 200 AND 299"):
        if shape.is_static(r["url"]) or not shape.request_ids(r["url"], r["req_body"]):
            continue
        seen.setdefault(r["template"], set()).add(r["identity"])
    order = {e["template"]: e["score"] for e in rank.endpoints(con)}
    todo = []
    for tpl, who in seen.items():
        for acct in accts:
            if acct not in who:
                todo.append((order.get(tpl, 0), acct, tpl))
    ui.section("Browse next (unlocks id swaps and the own-object control)")
    if todo:
        ui.table(["Score", "As", "Visit your own object on"],
                 [[s_, ui.c("bold", acct), tpl] for s_, acct, tpl in sorted(todo, key=lambda x: (-x[0], x[1], x[2]))[:a.limit]])
    else:
        ui.info("every endpoint with ids has been visited by every account")
    known = {t.split(" ", 1)[1].split(" {")[0] for t in seen} | {
        t["template"].split(" ", 1)[1].split(" {")[0] for t in con.execute("SELECT DISTINCT template FROM requests")}
    js = sorted({e for r in con.execute("SELECT endpoints FROM js_files") for e in json.loads(r["endpoints"] or "[]")}
                - known)
    if js:
        ui.section("In the JavaScript, never browsed")
        for e in js[: a.limit]:
            print("   " + e)
        print()
    for acct in accts:
        if not idx.get(acct, {}).get("fingerprint") and not ids[acct].get("markers"):
            ui.warn("%s has no identity fingerprint (no /me-style page captured, no markers): visit its profile "
                    "page, or plant a unique string in its data and run: hound id set %s --marker <string>"
                    % (acct, acct))
    if len(accts) < 2:
        ui.warn("only %d account with credentials — cross-account tests need two" % len(accts))


def account_from_file(path):
    """alice.har -> alice; alice-20261203-101500.har (hound capture) -> alice; admin-alice.har -> admin-alice."""
    import re as _re
    stem = os.path.splitext(os.path.basename(path))[0]
    return _re.sub(r"-\d{8}-\d{6}$", "", stem).lower()


def check_account(name):
    import re as _re
    if not _re.fullmatch(r"[a-z0-9][a-z0-9_]*(-[a-z0-9_]+)*", name.lower()) or _re.search(r"-\d{8}-\d{6}$", name):
        ui.err("account names: letters, digits, _ and - only (e.g. alice, admin-bob)")
        sys.exit(2)
    return name.lower()


def cmd_hunt(a):
    """The whole loop in one command: import new HARs (file name = account), test, verify, report back."""
    import glob
    import hashlib
    con = _con()
    files = []
    default = os.path.join(os.environ.get("HOUND_HARS") or os.path.expanduser("~/hars"), db.current() or "")
    for src in a.paths or [default]:
        src = os.path.expanduser(src)
        if os.path.isdir(src):
            files += sorted(glob.glob(os.path.join(src, "*.har")))
        elif os.path.isfile(src):
            files.append(src)
        else:
            ui.warn("%s does not exist yet" % src)
    new = 0
    for f in files:
        sha = hashlib.sha256(open(f, "rb").read()).hexdigest()
        if con.execute("SELECT 1 FROM imports WHERE sha256=?", (sha,)).fetchone():
            continue
        who = account_from_file(f)
        kept, skipped, creds = ING.import_har(f, who)
        if kept:                      # a file that matched nothing in scope is retried after a scope fix
            con.execute("INSERT INTO imports VALUES (?, ?, ?, ?)", (sha, f, who, db.now()))
            con.commit()
        new += 1
        ui.good("%s → %s: %d requests%s%s" % (os.path.basename(f), ui.c("bold", who), kept,
                                             ", %d out of scope skipped" % skipped if skipped else "",
                                             "" if creds else ui.c("yellow", ", no login found")))
    if files and not new:
        ui.info("no new HAR files")
    if not files:
        ui.info("no HAR files in %s — record some: hound capture alice" % ", ".join(a.paths or [default]))
    ids = db.identities()
    if not any(v.get("headers") for v in ids.values()):
        ui.err("no account has a login yet — save a HAR while logged in (see `hound id` for what is missing)")
        sys.exit(2)
    print()
    cmd_authz(argparse.Namespace(only=None, no_unauth=False))
    cand = [r["id"] for r in con.execute("SELECT id FROM findings WHERE status='candidate'")]
    if cand:
        print()
        cmd_verify(argparse.Namespace(id="all"))
    cmd_findings(a)
    a.limit = 10
    cmd_gaps(a)
    conf = [r["id"] for r in con.execute("SELECT id FROM findings WHERE status='confirmed' AND outcome IS NULL")]
    if conf:
        ui.good("confirmed: %s → hound report <id>" % ", ".join(map(str, conf)))
    cmd, why = next_step()
    print(ui.c("green", "[>]") + " next: " + ui.c("bold", cmd) + ui.c("dim", "   (" + why + ")"))


def cmd_setup(a):
    """Run bin/setup.sh: installs and checks everything, asking before each step."""
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    os.execvp("bash", ["bash", os.path.join(here, "bin", "setup.sh")])


def cmd_capture(a):
    from . import android
    name = db.current()
    if not name:
        ui.err("no program — hound init <name> --scope <host>")
        sys.exit(2)
    try:
        har, n = android.capture(check_account(a.account), name, say=ui.info, warn=ui.warn)
    except android.AndroidError as e:
        ui.err(str(e))
        sys.exit(1)
    ui.good("recorded %d requests as %s → %s" % (n, ui.c("bold", a.account.lower()), har))
    ui.info("next: hound capture <other account>, then: hound hunt")


def cmd_apk(a):
    from . import android
    try:
        android.copy_app(a.package, say=ui.info)
    except android.AndroidError as e:
        ui.err(str(e))
        sys.exit(1)
    ui.good("%s installed on the emulator" % a.package)


def cmd_findings(a):
    con = _con()
    rows = con.execute("SELECT * FROM findings ORDER BY id").fetchall()
    ui.section("Findings")
    if not rows:
        ui.info("none yet — hound authz")
        return
    ui.table(["Id", "Status", "Kind", "Sev", "Endpoint", "Owner → actor", "Outcome"],
             [[r["id"], ui.verdict(r["status"]), ui.verdict(r["kind"]), r["severity"], r["template"],
               "%s → %s" % (r["owner"], r["actor"]), r["outcome"] or "-"] for r in rows])


def cmd_verify(a):
    con = _con()
    if a.id != "all" and not a.id.isdigit():
        ui.err("verify takes a finding id (see hound findings) or 'all'")
        sys.exit(2)
    ids = [r["id"] for r in con.execute("SELECT id FROM findings WHERE status='candidate'")] if a.id == "all" \
        else [int(a.id)]
    if not ids:
        ui.info("no candidates to verify")
        return
    client = _client(a)
    for fid in ids:
        ui.info("finding %d" % fid)
        try:
            status, checks = authz.verify(con, client, fid, on_event=_emit)
        except (net.Refused, LookupError) as e:
            ui.bad(str(e))
            continue
        for ch in checks or []:
            mark = {True: ui.c("green", "pass"), False: ui.c("red", "FAIL"), None: ui.c("yellow", "n/a ")}[ch["pass"]]
            print("      %s  %s%s" % (mark, ch["check"], ("  — " + ch["note"]) if ch.get("note") else ""))
        (ui.good if status == "confirmed" else ui.warn if status == "candidate" else ui.bad)(
            "finding %d → %s" % (fid, ui.verdict(status)))


def cmd_report(a):
    con = _con()
    try:
        path, outcome, fl, cost = report.draft(con, int(a.id), a.model)
    except report.llm.LLMError as e:
        ui.err(str(e))
        sys.exit(1)
    ui.good("draft: %s" % path)
    (ui.good if outcome == "accepted" else ui.warn)("pre-submit check: likely %s" % outcome)
    for x in fl:
        ui.warn(x)
    ui.info("2 model calls · list-price equivalent $%.4f (billed to your plan)" % cost)


def cmd_outcome(a):
    con = _con()
    report.record_outcome(con, int(a.id), a.outcome, a.payout)
    ui.setting("OUTCOME", "%s → %s%s" % (a.id, a.outcome, (" ($%g)" % a.payout) if a.payout else ""))


def cmd_stats(a):
    st, paid = report.stats()
    ui.section("Your triage history (all programs)")
    if not st:
        ui.info("no outcomes yet — after triage: hound outcome <id> accepted --payout 500")
        return
    rows = []
    for kind, oc in sorted(st.items()):
        total = sum(oc.values())
        acc = oc.get("accepted", 0)
        rows.append([kind, total, "%d%%" % round(100 * acc / total), ", ".join("%s %d" % kv for kv in sorted(oc.items()))])
    ui.table(["Class", "Reported", "Accepted", "Outcomes"], rows)
    ui.info("total paid: $%g" % paid)


def cmd_js(a):
    con = _con()
    ch = diff.js_refresh(con, _client(a), on_event=_emit)
    for u, n, added in ch:
        for e in added:
            ui.good("new in %s: %s" % (u.rsplit("/", 1)[-1], e))
    ui.info("%d JS file%s changed" % (len(ch), "" if len(ch) == 1 else "s"))


def cmd_snap(a):
    sid, n = diff.snapshot(_con(), a.label or "")
    ui.good("snapshot %d · %d items" % (sid, n))


def cmd_diff(a):
    sid, items = diff.new_since_last(_con())
    if sid is None:
        ui.info("no snapshot yet — hound snap")
        return
    ui.section("New since snapshot %d" % sid)
    if not items:
        ui.info("nothing new")
        return
    ui.table(["Source", "Endpoint"], [[k, v] for k, v in items])


def cmd_log(a):
    for r in list(_con().execute("SELECT ts, text FROM events ORDER BY rowid DESC LIMIT ?", (a.n,)))[::-1]:
        print(ui.c("dim", r["ts"]) + "  " + r["text"])


def cmd_status(a):
    st, paid = report.stats()
    tot = sum(sum(v.values()) for v in st.values())
    acc = sum(v.get("accepted", 0) for v in st.values())
    ui.banner("%d reported · %d accepted · $%g paid" % (tot, acc, paid) if tot else "")
    name = db.current()
    ui.section("Program")
    if not name:
        ui.info("no program — hound init <name> --scope host")
        return
    con = _con()
    q = lambda s, *p: con.execute(s, p).fetchone()[0]
    ids = db.identities()
    fin = {r[0]: r[1] for r in con.execute("SELECT status, COUNT(*) FROM findings GROUP BY status")}
    scope_lines = open(os.path.join(db.pdir(), "scope.txt")).read().split()
    ui.table(["Name", "Current Setting"], [
        ["PROGRAM", ui.c("bold", name)],
        ["SCOPE", ", ".join(scope_lines) or ui.c("yellow", "empty")],
        ["ACCOUNTS", ", ".join("%s%s" % (n, "" if v.get("headers") else "(no creds)") for n, v in sorted(ids.items())) or "-"],
        ["TRAFFIC", "%d requests · %d endpoints" % (q("SELECT COUNT(*) FROM requests"),
                                                    q("SELECT COUNT(DISTINCT template) FROM requests"))],
        ["NEW", "%d endpoints since last snap" % len(diff.new_templates(con))],
        ["TESTS", "%d comparisons" % q("SELECT COUNT(*) FROM tests")],
        ["FINDINGS", " · ".join("%s %d" % (ui.verdict(k), v) for k, v in sorted(fin.items())) or "-"],
    ])


GUIDE = [
    ("Start", [
        ("hound setup", "once per Mac: installs everything, asks before each step"),
        ("hound init <program> --scope <host>", "once per program, hosts from its scope page"),
        ("hound use <program>", "switch between programs"),
    ]),
    ("Record (one per test account)", [
        ("hound apk <package>", "Android: app not on the emulator yet (phone on USB)"),
        ("hound capture <account>", "Android: use the app as that account, press Enter when done"),
        ("Chrome → Save all as HAR", "websites: save as ~/hars/<program>/<account>.har"),
    ]),
    ("Hunt", [
        ("hound hunt", "after recording; rerun any time you record more"),
        ("hound gaps", "what to browse next, as which account"),
        ("hound findings", "list what was found and its status"),
    ]),
    ("Report", [
        ("hound report <id>", "a finding says confirmed: draft + pre-submit check"),
        ("hound outcome <id> <result> [--payout N]", "after triage: accepted, duplicate, na, informative"),
    ]),
    ("Every week", [
        ("hound snap", "save today's endpoints as the baseline"),
        ("hound js · hound diff", "later: see what the app added since"),
    ]),
    ("Anytime", [
        ("hound status · hound stats · hound log", "where you are · your triage record · history"),
        ("hound id", "check each account has a login (re-set an expired one here)"),
    ]),
]


def next_step():
    """The one thing to do now, from the current state."""
    import glob
    import hashlib
    name = db.current()
    if not name:
        return "hound init <program> --scope <host>", "no program yet"
    con = _con()
    folder = os.path.join(os.environ.get("HOUND_HARS") or os.path.expanduser("~/hars"), name)
    hars = sorted(glob.glob(os.path.join(folder, "*.har")))
    done = {r[0] for r in con.execute("SELECT sha256 FROM imports")}
    fresh = [h for h in hars if hashlib.sha256(open(h, "rb").read()).hexdigest() not in done]
    accts = [n for n, v in db.identities().items() if v.get("headers")]
    reports = os.path.join(db.pdir(), "reports")
    if fresh:
        return "hound hunt", "%d new recording%s in %s" % (len(fresh), "" if len(fresh) == 1 else "s", folder)
    if not accts:
        return "hound capture alice", "nothing recorded yet (websites: save alice.har into %s)" % folder
    if len(accts) < 2:
        return "hound capture bob", "only one account recorded; cross-account tests need two"
    if con.execute("SELECT 1 FROM findings WHERE status='candidate'").fetchone():
        return "hound hunt", "unconfirmed findings waiting for their double-check"
    for r in con.execute("SELECT id FROM findings WHERE status='confirmed' AND outcome IS NULL ORDER BY id"):
        if not os.path.exists(os.path.join(reports, "F%d.md" % r["id"])):
            return "hound report %d" % r["id"], "finding %d is confirmed and has no report yet" % r["id"]
    for r in con.execute("SELECT id FROM findings WHERE outcome IS NULL ORDER BY id"):
        if os.path.exists(os.path.join(reports, "F%d.md" % r["id"])):
            return ("hound outcome %d accepted" % r["id"],
                    "after Bugcrowd triages finding %d, record what happened (accepted/duplicate/na/...)" % r["id"])
    if not con.execute("SELECT 1 FROM snapshots").fetchone():
        return "hound snap", "save a baseline so next week's diff shows what changed"
    return "hound gaps", "browse what it lists as each account, record again, then hound hunt"


def cmd_guide(a):
    ui.section("Commands")
    w = max(len(c) for _g, rows in GUIDE for c, _w in rows)
    for group, rows in GUIDE:
        print("   " + ui.c("bold", group))
        for cmd, when in rows:
            print("     %s  %s" % (ui.c("cyan", cmd.ljust(w)), when))
        print()
    try:
        cmd, why = next_step()
        print(ui.c("green", "[>]") + " next: " + ui.c("bold", cmd) + ui.c("dim", "   (" + why + ")"))
    except SystemExit:
        pass
    print()


def cmd_console(a):
    try:
        import readline
        hist = os.path.join(db.HOME, "history")
        try:
            readline.read_history_file(hist)
        except OSError:
            pass
    except ImportError:
        readline = hist = None
    cmd_status(a)
    cmd_guide(a)
    ui.info("type a command without 'hound' (e.g. hunt), 'help' for this list, 'exit' to leave")
    while True:
        name = db.current()
        prompt = ui.c("bold", "hound") + ((" (" + ui.c("red", name) + ")") if name else "") + " > "
        try:
            line = input(prompt).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if line in ("exit", "quit"):
            break
        if not line:
            continue
        try:
            main(shlex.split(line[6:] if line.startswith("hound ") else line if line not in ("?",) else "help"))
        except SystemExit:
            pass
        except KeyboardInterrupt:
            print()
        except Exception as e:                  # one bad command must not end the console
            ui.err("%s: %s" % (type(e).__name__, e))
    if readline and hist:
        try:
            readline.write_history_file(hist)
        except OSError:
            pass


def main(argv=None):
    ap = argparse.ArgumentParser(prog="hound", description=__doc__.split("\n\n")[0])
    sp = ap.add_subparsers(dest="cmd", metavar="command")
    p = sp.add_parser("init", help="create a program workspace")
    p.add_argument("program")
    p.add_argument("--scope", action="append", default=[])
    p.add_argument("--oos", action="append", default=[])
    p.set_defaults(fn=cmd_init)
    p = sp.add_parser("use", help="select a program")
    p.add_argument("program")
    p.set_defaults(fn=cmd_use)
    p = sp.add_parser("import", help="import a HAR captured as one account")
    p.add_argument("file")
    p.add_argument("--as", dest="as_", required=True)
    p.set_defaults(fn=cmd_import)
    p = sp.add_parser("id", help="list or set account credentials/markers")
    p.add_argument("action", nargs="?", default="list", choices=["list", "set"])
    p.add_argument("name", nargs="?")
    p.add_argument("--header", action="append")
    p.add_argument("--marker", action="append")
    p.set_defaults(fn=cmd_id)
    p = sp.add_parser("map", help="endpoints ranked by expected value")
    p.add_argument("--new", action="store_true")
    p.add_argument("--limit", type=int, default=40)
    p.set_defaults(fn=cmd_map)
    p = sp.add_parser("authz", help="differential access-control tests")
    p.add_argument("--only")
    p.add_argument("--no-unauth", action="store_true")
    p.set_defaults(fn=cmd_authz)
    p = sp.add_parser("allow-write", help="allow state-changing replays on one endpoint template")
    p.add_argument("template")
    p.set_defaults(fn=cmd_allow_write)
    sp.add_parser("help", help="command list, when to use each, and your next step").set_defaults(fn=cmd_guide)
    sp.add_parser("setup", help="install/check everything (asks before each step)").set_defaults(fn=cmd_setup)
    p = sp.add_parser("capture", help="android: record the app's traffic as one account")
    p.add_argument("account")
    p.set_defaults(fn=cmd_capture)
    p = sp.add_parser("apk", help="android: copy an app from your USB phone to the emulator")
    p.add_argument("package")
    p.set_defaults(fn=cmd_apk)
    p = sp.add_parser("hunt", help="import new HARs in a folder (file name = account), test, verify, report")
    p.add_argument("paths", nargs="*", help="folder(s) or .har files (default: ~/hars/<program>)")
    p.set_defaults(fn=cmd_hunt)
    sp.add_parser("findings", help="list findings").set_defaults(fn=cmd_findings)
    p = sp.add_parser("gaps", help="what to browse next, as which account")
    p.add_argument("--limit", type=int, default=30)
    p.set_defaults(fn=cmd_gaps)
    p = sp.add_parser("verify", help="rerun + own-object control")
    p.add_argument("id")
    p.set_defaults(fn=cmd_verify)
    p = sp.add_parser("report", help="draft + pre-submit check")
    p.add_argument("id")
    p.add_argument("--model")
    p.set_defaults(fn=cmd_report)
    p = sp.add_parser("outcome", help="record the triage result")
    p.add_argument("id")
    p.add_argument("outcome")
    p.add_argument("--payout", type=float)
    p.set_defaults(fn=cmd_outcome)
    sp.add_parser("stats", help="your triage history").set_defaults(fn=cmd_stats)
    sp.add_parser("js", help="refetch in-scope JS, extract endpoints").set_defaults(fn=cmd_js)
    p = sp.add_parser("snap", help="snapshot the endpoint map")
    p.add_argument("label", nargs="?")
    p.set_defaults(fn=cmd_snap)
    sp.add_parser("diff", help="what is new since the last snapshot").set_defaults(fn=cmd_diff)
    p = sp.add_parser("log", help="event log")
    p.add_argument("-n", type=int, default=30)
    p.set_defaults(fn=cmd_log)
    sp.add_parser("status", help="program overview").set_defaults(fn=cmd_status)
    sp.add_parser("console", help="interactive prompt").set_defaults(fn=cmd_console)
    a = ap.parse_args(argv)
    if not getattr(a, "fn", None):
        if sys.stdin.isatty() and sys.stdout.isatty():
            return cmd_console(a)
        cmd_status(a)
        cmd_guide(a)
        return
    a.fn(a)
