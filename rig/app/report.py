"""report — drafts from evidence, then a separate skeptical-triager pass.

The severity line comes from the harness (disprove.json's VRT floor, raised only by a proven chain).
The writer model never sets it. The triager call shares no context with the writer: it sees only the
finished draft and the program brief, and its objections are appended to the file.
"""
import json
import os
import time

from . import engine as E
from . import model as M
from . import prompts as P
from . import loop as L
from . import ui


def _evidence(st, row):
    bundle = (row.get("evidence") or "").strip()
    verdict, _ = E.read_verdict(bundle)
    disprove = {}
    try:
        with open(os.path.join(E.REPO, bundle, "disprove.json")) as f:
            disprove = json.load(f)
    except (OSError, ValueError):
        pass
    probes = [e for e in L.probelog(st["target"], row["id"]) if e.get("kind") in ("probe", "verify")]
    files = []
    try:
        files = sorted(os.listdir(os.path.join(E.REPO, bundle)))
    except OSError:
        pass
    return {
        "bundle": bundle,
        "bundle_files": files,
        "verdict": {k: v for k, v in (verdict or {}).items() if k not in ("signal",)},
        "disprove": disprove,
        "probes": [{"why": e.get("why"), "args": P._redact(e.get("args")),
                    "passed": (e.get("result") or {}).get("passed"),
                    "verdict": (e.get("result") or {}).get("verdict"),
                    "bundle": e.get("bundle")} for e in probes],
    }


def render(st, row, ev, body):
    vrt = (ev.get("disprove") or {}).get("vrt") or {}
    sev = vrt.get("severity", "unset")
    lines = [
        "# %s" % body["title"], "",
        "- **Target:** %s · %s" % (st["target"], row.get("target")),
        "- **Severity (harness floor):** %s — %s" % (sev, vrt.get("rationale", "")),
    ]
    if vrt.get("raises"):
        lines.append("- **To raise it:** %s" % vrt["raises"])
    lines += ["- **Evidence bundle:** `%s` (%s)" % (ev["bundle"], ", ".join(ev["bundle_files"]) or "empty"),
              "", "## Summary", body["summary"], "", "## Steps to reproduce"]
    lines += ["%d. %s" % (i, s) for i, s in enumerate(body["steps"], 1)]
    lines += ["", "## Impact (demonstrated)", body["impact_demonstrated"], ""]
    if body["not_demonstrated"]:
        lines += ["## Not demonstrated"] + ["- %s" % s for s in body["not_demonstrated"]] + [""]
    lines += ["## Root cause", body["root_cause"], "", "## Fix", body["fix"], ""]
    return "\n".join(lines)


def run(st, budget, model=None, only=None):
    vst = {"target": st["target"], "surface": st["surface"], "method": st["method"]}
    _, header, rows = E.ledger(vst)
    finds = [r for r in rows or [] if r.get("status") == "CLOSED-finding" and (not only or r["id"] == only)]
    if not finds:
        ui.note("no CLOSED-finding rows to report%s" % (" for %s" % only if only else ""))
        return []
    outdir = os.path.join(E.target_dir(st["target"]), "reports")
    os.makedirs(outdir, exist_ok=True)
    written = []
    for row in finds:
        ev = _evidence(st, row)
        if not (ev.get("disprove") or {}).get("survived"):
            ui.warn("%s  no surviving disprove.json in its bundle — not drafting" % row["id"])
            continue
        ui.step("%s  drafting from evidence" % row["id"])
        body = M.ask("report:%s" % row["id"], P.SYSTEM_REPORT, P.report_prompt(st, row, ev),
                     P.REPORT_SCHEMA, budget, model, st["target"])
        md = render(st, row, ev, body)
        ui.step("%s  skeptical triage pass" % row["id"])
        tri = M.ask("triage:%s" % row["id"], P.SYSTEM_TRIAGE, P.triage_prompt(st, md),
                    P.TRIAGE_SCHEMA, budget, model, st["target"])
        md += "\n---\n## Pre-submit triage (not part of the report)\n"
        md += "- **Likely outcome:** %s\n" % tri["likely_outcome"]
        for key, label in (("objections", "Objections"), ("overclaims", "Overclaims"),
                           ("missing_evidence", "Missing evidence")):
            if tri[key]:
                md += "\n**%s**\n" % label + "".join("- %s\n" % s for s in tri[key])
        path = os.path.join(outdir, "%s.md" % row["id"])
        with open(path, "w") as f:
            f.write(md)
        E.event(st["target"], "REPORT row=%s outcome=%s file=%s" % (row["id"], tri["likely_outcome"],
                                                                     os.path.relpath(path, E.REPO)))
        ui.good("%s  %s  (triage: %s)" % (row["id"], os.path.relpath(path, E.REPO), tri["likely_outcome"]))
        written.append(path)
    return written
