"""report — draft from evidence, then a pre-submit check that learns from your past triage outcomes.

Severity is the mechanical floor from authz.severity(); the writer never sets it. The check combines
fixed rules (not verified, control missing, ids not enumerable, no PII, already reported here, named in
brief.md) with a separate skeptical-triager model call that sees your outcome history for this bug class.
"""
import json
import os
import sqlite3

from . import db, llm

WRITER = """You write the body of a bug-bounty report from harness evidence. Rules:
- Only what the evidence shows. Anything plausible but unproven goes in not_demonstrated.
- Severity is fixed by the harness; do not mention CVSS or priority.
- Plain short sentences, exact reproducible steps, no hype."""
WRITER_SCHEMA = {"type": "object", "additionalProperties": False,
                 "required": ["title", "summary", "steps", "impact", "not_demonstrated", "fix"],
                 "properties": {"title": {"type": "string"}, "summary": {"type": "string"},
                                "steps": {"type": "array", "items": {"type": "string"}},
                                "impact": {"type": "string"},
                                "not_demonstrated": {"type": "array", "items": {"type": "string"}},
                                "fix": {"type": "string"}}}
TRIAGER = """You are a skeptical Bugcrowd triager reading a report before submission. You did not write it.
List every reason it would be closed or downgraded: by design, duplicate-prone, out of scope, overstated
impact, missing evidence, unreproducible steps. Weigh the researcher's past outcomes for this bug class.
Be short and specific; if it is solid, say so."""
TRIAGER_SCHEMA = {"type": "object", "additionalProperties": False,
                  "required": ["likely_outcome", "objections"],
                  "properties": {"likely_outcome": {"type": "string", "enum": [
                      "accepted", "downgraded", "not-applicable", "duplicate-risk", "needs-more-info"]},
                      "objections": {"type": "array", "items": {"type": "string"}}}}
OUTCOMES = ("accepted", "duplicate", "na", "informative", "downgraded", "won't-fix")


def stats():
    """Outcomes across every program: {kind: {outcome: n}} and payout totals."""
    out, paid = {}, 0.0
    root = db.programs_dir()
    for name in sorted(os.listdir(root)) if os.path.isdir(root) else []:
        path = os.path.join(root, name, "hound.db")
        if not os.path.exists(path):
            continue
        con = sqlite3.connect(path)
        con.row_factory = sqlite3.Row
        try:
            for r in con.execute("SELECT kind, outcome, payout FROM findings WHERE outcome IS NOT NULL"):
                out.setdefault(r["kind"], {}).setdefault(r["outcome"], 0)
                out[r["kind"]][r["outcome"]] += 1
                paid += r["payout"] or 0
        except sqlite3.Error:
            pass
        con.close()
    return out, paid


def flags(con, f, ev):
    fl = []
    path = f["template"].split(" ", 2)[2]
    if f["status"] != "confirmed":
        fl.append("not confirmed (status %s) — run `hound verify %d` first" % (f["status"], f["id"]))
    ctl = [c for c in (ev.get("verify") or {}).get("checks", []) if c["check"].startswith("control")]
    if not ctl or ctl[0].get("pass") is None:
        fl.append("no own-object control: a triager can call this public data")
    if "{uuid}" in path and "{int}" not in path:
        fl.append("ids are UUIDs: show how an attacker learns a victim's id, or expect a downgrade")
    if not ev.get("pii"):
        fl.append("no PII in the leaked markers: name exactly what sensitive data is exposed")
    prev = con.execute("SELECT id, outcome FROM findings WHERE template=? AND id!=? AND outcome IS NOT NULL",
                       (f["template"], f["id"])).fetchall()
    for p in prev:
        fl.append("you already reported this endpoint (finding %d: %s)" % (p["id"], p["outcome"]))
    try:
        with open(os.path.join(db.pdir(), "brief.md")) as fh:
            brief = fh.read().lower()
        for seg in [s for s in path.split("/") if s and not s.startswith("{") and len(s) > 3]:
            if seg.lower() in brief:
                fl.append("brief.md mentions '%s' — check it is not a known issue or out of scope" % seg)
                break
    except OSError:
        pass
    return fl


def draft(con, fid, model=None):
    f = con.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
    if not f:
        raise SystemExit("no finding %s" % fid)
    ev = json.loads(f["evidence"])
    fl = flags(con, f, ev)
    evidence = {"kind": f["kind"], "endpoint": f["template"], "url": f["url"], "method": f["method"],
                "owner_account": f["owner"], "actor": f["actor"], "baseline_status": ev.get("baseline_status"),
                "actor_status": ev.get("status"), "owner_markers_in_actor_response": ev.get("markers_hit"),
                "verify": {k: v for k, v in (ev.get("verify") or {}).items() if k != "proof"},
                "note": "The HTTP transcripts are appended to the report verbatim by the harness; refer to them, "
                        "do not restate them. Credentials are shown as labels."}
    body, c1 = llm.ask(WRITER, "EVIDENCE (harness-written):\n" + json.dumps(evidence, indent=1),
                       WRITER_SCHEMA, model)
    md = ["# %s" % body["title"], "",
          "- **Endpoint:** `%s`" % f["template"],
          "- **Severity (harness floor):** %s — %s" % (f["severity"], ev.get("severity_rationale", "")),
          "- **Accounts:** owner `%s`, read by `%s`" % (f["owner"], f["actor"]), "",
          "## Summary", body["summary"], "", "## Steps to reproduce"]
    md += ["%d. %s" % (i, s) for i, s in enumerate(body["steps"], 1)]
    md += ["", "## Impact (demonstrated)", body["impact"], ""]
    if body["not_demonstrated"]:
        md += ["## Not demonstrated"] + ["- " + s for s in body["not_demonstrated"]] + [""]
    md += ["## Fix", body["fix"], ""]
    proof = (ev.get("verify") or {}).get("proof") or {}
    if proof:
        md += ["## Evidence (harness transcripts)"]
        for label, key in (("Request as %s for %s's object" % (f["actor"], f["owner"]), "actor_request"),
                           ("Control: %s's own object" % f["actor"], "control_request")):
            if proof.get(key):
                md += ["**%s**" % label, "```http", proof[key], "```", ""]
    obs = (ev.get("verify") or {}).get("observed_ids") or {}
    if obs:
        md += ["**Object ids observed per account:** " + "; ".join("%s: %s" % (k, ", ".join(v))
                                                                  for k, v in sorted(obs.items())), ""]
    report = "\n".join(md)
    st, _paid = stats()
    hist = st.get(f["kind"], {})
    brief = ""
    try:
        with open(os.path.join(db.pdir(), "brief.md")) as fh:
            brief = fh.read()[:6000]
    except OSError:
        pass
    tri, c2 = llm.ask(TRIAGER, "PROGRAM BRIEF:\n%s\n\nRESEARCHER'S PAST OUTCOMES FOR %s: %s\n\nRULE FLAGS:\n%s\n\n"
                      "REPORT:\n%s" % (brief or "(none)", f["kind"], json.dumps(hist) or "none",
                                       "\n".join("- " + x for x in fl) or "(none)", report),
                      TRIAGER_SCHEMA, model)
    report += "\n---\n## Pre-submit check (not part of the report)\n"
    report += "- **Likely outcome:** %s\n" % tri["likely_outcome"]
    if hist:
        report += "- **Your history for %s:** %s\n" % (f["kind"], ", ".join("%s %d" % kv for kv in sorted(hist.items())))
    for x in fl:
        report += "- [rule] %s\n" % x
    for x in tri["objections"]:
        report += "- [triager] %s\n" % x
    out = os.path.join(db.pdir(), "reports")
    os.makedirs(out, exist_ok=True)
    path = os.path.join(out, "F%d.md" % fid)
    with open(path, "w") as fh:
        fh.write(report)
    db.event(con, "REPORT finding=%d outcome=%s" % (fid, tri["likely_outcome"]))
    return path, tri["likely_outcome"], fl, c1 + c2


def record_outcome(con, fid, outcome, payout=None):
    if outcome not in OUTCOMES:
        raise SystemExit("outcome must be one of: " + ", ".join(OUTCOMES))
    n = con.execute("UPDATE findings SET outcome=?, payout=?, status=CASE WHEN status='candidate' THEN status "
                    "ELSE 'reported' END WHERE id=?", (outcome, payout, fid)).rowcount
    if not n:
        raise SystemExit("no finding %s" % fid)
    db.event(con, "OUTCOME finding=%s %s payout=%s" % (fid, outcome, payout))
    con.commit()
