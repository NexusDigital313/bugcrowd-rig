"""prompts — the fixed system prompts and the answer schemas for each kind of model call.

Each call is ONE bounded question with a fixed answer shape. The model proposes; the program checks
the answer and runs it through the verbs, which enforce scope, rate and the verify gate in code.
"""
import json
import os

from . import engine as E

SKILL_CAP = int(os.environ.get("RIG_SKILL_CAP", "24000"))   # chars of method text per call
ROE_NAMES = ("RoE.md", "ROE.md", "roe.md", "rules.md", "brief.md", "RESUME.md")


def _read(path, cap):
    try:
        with open(path, errors="replace") as f:
            s = f.read()
    except OSError:
        return None
    return s if len(s) <= cap else s[:cap] + "\n[... truncated at %d chars]" % cap


def _lines(path, n=40):
    try:
        with open(path) as f:
            out = [ln.strip() for ln in f if ln.strip() and not ln.strip().startswith("#")]
    except OSError:
        return "(none)"
    more = " (+%d more)" % (len(out) - n) if len(out) > n else ""
    return ", ".join(out[:n]) + more if out else "(empty)"


def method_text(method):
    return _read(os.path.join(E.REPO, "skills", method, "SKILL.md"), SKILL_CAP) or "(method text missing)"


def target_block(st):
    tdir = E.target_dir(st["target"])
    parts = ["target: %s · method: %s · surface: %s" % (st["target"], st["method"], st["surface"]),
             "in scope: " + _lines(os.path.join(tdir, "scope.txt")),
             "out of scope: " + _lines(os.path.join(tdir, "oos.txt"))]
    for name in ROE_NAMES:
        s = _read(os.path.join(tdir, name), 6000)
        if s:
            parts.append("--- %s ---\n%s" % (name, s))
            break
    return "\n".join(parts)


# ------------------------------------------------------------------------------------------ hunt
SYSTEM_HUNT = """You are the reasoning step of an authorized bug-bounty test harness.
You do not run anything. Each call you see ONE ledger row and choose ONE next action for it, as JSON.
The harness checks your answer, enforces scope and rate limits in code, runs the test through a
mechanical oracle, and records what actually happened. You never see raw response bodies; you see the
oracle's verdict and a small bounded signal block.

Rules:
- Stay inside the program's scope and rules of engagement. Out-of-scope requests are refused by the harness
  and waste the row's budget.
- Stop at proof of concept: one marker, non-destructive, no data beyond the marker.
- A row is closed only by evidence. "close_safe" is accepted only after at least one probe of this row ran
  and did not pass. Do not close a row you have not tested.
- If you cannot test the row without something only the human can provide (a second account, a token, a
  device, an authenticated browser step, a different network vantage), choose "block" and name the exact input.
- Change the probe when the history shows it failed for a fixable reason (bad-input, wrong marker, wrong
  path). Do not repeat an identical probe.
- "why" is one short sentence. No reports, no prose about what you would do."""


def hunt_schema(surface):
    probe_props = {k: _json_type(v) for k, v in E.probe_keys(surface).items()}
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["action", "why"],
        "properties": {
            "action": {"type": "string", "enum": ["probe", "close_safe", "static_fp", "block"]},
            "why": {"type": "string", "maxLength": 400},
            "probe": {"type": "object", "additionalProperties": False, "properties": probe_props},
            "block_category": {"type": "string", "enum": sorted(E.BLOCK_CATEGORIES)},
            "block_reason": {"type": "string", "maxLength": 400},
            "new_rows": {
                "type": "array", "maxItems": 3,
                "items": {"type": "object", "additionalProperties": False,
                          "required": ["where", "technique"],
                          "properties": {"where": {"type": "string", "maxLength": 300},
                                         "technique": {"type": "string", "maxLength": 200}}}},
        },
    }


def _json_type(prop):
    t = prop.get("type", "string")
    out = {"type": t}
    if t == "array":
        out["items"] = {"type": (prop.get("items") or {}).get("type", "string")}
    return out


def hunt_system(st):
    """Everything that is the same for every row of this engagement goes in the system prompt, so
    consecutive calls share a byte-identical prefix and the prompt cache can reuse it."""
    keys = E.probe_keys(_surface(st))
    arg_ref = "\n".join("  %s (%s): %s" % (k, v.get("type", "string"), v.get("description", ""))
                        for k, v in sorted(keys.items()))
    return "\n\n".join([
        SYSTEM_HUNT,
        "== METHOD: %s ==\n%s" % (st["method"], method_text(st["method"])),
        "== TARGET ==\n" + target_block(st),
        "== PROBE ARGUMENTS (surface %s) ==\n%s" % (_surface(st), arg_ref or "  (none)"),
    ])


def hunt_prompt(st, row, history, candidate, window, probes_left):
    blocks = [
        "STEP: hunt",
        "== ROW ==\nid: %s\nwhere: %s\ntechnique: %s\nstatus: %s\nnote: %s" % (
            row.get("id"), row.get("target"), row.get("technique"), row.get("status"), row.get("result", "")),
    ]
    if candidate:
        slim = {k: v for k, v in candidate.items() if k not in ("snippet", "raw")}
        blocks.append("== STATIC-ENGINE CANDIDATE ==\n" + json.dumps(slim, indent=1)[:4000])
    if window:
        blocks.append("== SOURCE WINDOW (%s, anchor line %s) ==\n%s" % (
            window["path"], window["anchor_line"], window["text"]))
    if history:
        blocks.append("== HISTORY FOR THIS ROW (oldest first) ==\n" + "\n".join(history))
    else:
        blocks.append("== HISTORY FOR THIS ROW ==\n(no probes yet)")
    acts = ["probe       — fire one test. Put the arguments in \"probe\" (the harness sets row and label).",
            "close_safe  — the row is not vulnerable. Only after a probe of it ran and did not pass.",
            "block       — needs human input: set block_category and the exact missing input in block_reason."]
    if window:
        acts.insert(2, "static_fp   — the SOURCE WINDOW shows this is a false positive (say why).")
    blocks.append("== ACTIONS ==\n" + "\n".join(acts) +
                  "\nOptional new_rows (max 3): new OPEN rows to chase a telltale from the signal block."
                  "\nProbes left for this row: %d." % probes_left)
    return "\n\n".join(blocks)


def _surface(st):
    return E.H._oracle_surface(st)


# -------------------------------------------------------------------------------------- disprove
_DISPROVE_BASE = """You are the disprove step of a bug-bounty test harness. A probe passed; your only job
is to help kill it as a false positive. You do not run anything; you answer as JSON.
"""

SYSTEM_DISPROVE = {
    "api": _DISPROVE_BASE + """
For an IDOR/BOLA candidate the harness needs a RE-SCOPE CONTROL: the same request, but pointed at the
ATTACKER's OWN object (account A), with the victim's (B's) marker still expected. If A's own object also
shows B's marker, the endpoint just echoes data and the candidate is refuted.

Return control_url (A's own object). If the history does not let you name A's own object, set "cannot"
with the exact missing input instead. Do not guess an id.""",
    "android": _DISPROVE_BASE + """
For an Android IPC candidate the harness needs a NEGATIVE CONTROL: the SAME entry point (same command,
same component, same action, same scheme and host) fired with the attacker-controlled input REMOVED or
replaced by a harmless value, with the same marker expected. If the marker still appears, the app does
this on its own and the candidate is refuted.

Return control_poc: exactly one `am ...` or `content ...` command. Change only the attacker-controlled
value (drop the parameter, or set it to a benign value). Do not change the component, action, scheme or
host: the harness rejects a control that does. If you cannot tell which part is the attacker input, set
"cannot" instead.""",
}

DISPROVE_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["why"],
    "properties": {
        "control_url": {"type": "string", "maxLength": 2000},
        "control_poc": {"type": "string", "maxLength": 2000},
        "cannot": {"type": "string", "maxLength": 400},
        "why": {"type": "string", "maxLength": 400},
    },
}


def disprove_prompt(st, row, orig_args, verdict, surface="api"):
    ids = verdict.get("identities") or {}
    slim_ids = {k: {"status": v.get("status"), "marker_present": v.get("marker_present")} for k, v in ids.items()}
    return "\n\n".join([
        "STEP: disprove",
        "== TARGET ==\n" + target_block(st),
        "== ROW ==\nid: %s\nwhere: %s\ntechnique: %s" % (row.get("id"), row.get("target"), row.get("technique")),
        "== PASSING PROBE (arguments you would re-use) ==\n" + json.dumps(_redact(orig_args), indent=1),
        "== ORACLE VERDICT ==\n" + json.dumps({"verdict": verdict.get("verdict"), "pass": verdict.get("pass"),
                                               "identities": slim_ids}, indent=1),
        ("Name A's OWN object URL for the re-scope control (control_url), or set \"cannot\"." if surface == "api"
         else "Give the negative-control command (control_poc), or set \"cannot\"."),
    ])


def _redact(args):
    """Header values are credentials: the model sees the header names only."""
    out = {}
    for k, v in (args or {}).items():
        if k.endswith("_header") and isinstance(v, list):
            out[k] = [str(h).split(":", 1)[0] + ": <redacted>" for h in v]
        else:
            out[k] = v
    return out


# ---------------------------------------------------------------------------------------- report
SYSTEM_REPORT = """You write the body of a bug-bounty report from harness evidence. Strict rules:
- Use ONLY what the evidence shows. Every impact claim must be something the evidence demonstrates.
- Put anything plausible but not demonstrated in "not_demonstrated", never in the impact.
- Severity is fixed by the harness and is not yours to set or argue for. Do not mention CVSS or priority.
- Plain, short sentences. No hype words (critical, devastating, full takeover) unless the evidence proves it.
- Steps must be exact and reproducible from the evidence."""

REPORT_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["title", "summary", "steps", "impact_demonstrated", "not_demonstrated", "root_cause", "fix"],
    "properties": {
        "title": {"type": "string", "maxLength": 160},
        "summary": {"type": "string", "maxLength": 800},
        "steps": {"type": "array", "maxItems": 15, "items": {"type": "string", "maxLength": 600}},
        "impact_demonstrated": {"type": "string", "maxLength": 800},
        "not_demonstrated": {"type": "array", "maxItems": 10, "items": {"type": "string", "maxLength": 300}},
        "root_cause": {"type": "string", "maxLength": 800},
        "fix": {"type": "string", "maxLength": 800},
    },
}

SYSTEM_TRIAGE = """You are a skeptical Bugcrowd triager reading a report before it is submitted. You did
not write it. Find every reason it would be closed or downgraded: not applicable, by design, duplicate-prone,
out of scope, impact overstated, evidence missing, steps not reproducible, wrong vulnerability category.
Be specific and short. If it is solid, say so plainly."""

TRIAGE_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["likely_outcome", "objections", "overclaims", "missing_evidence"],
    "properties": {
        "likely_outcome": {"type": "string", "enum": ["accepted", "downgraded", "not-applicable", "duplicate-risk",
                                                      "needs-more-info"]},
        "objections": {"type": "array", "maxItems": 8, "items": {"type": "string", "maxLength": 300}},
        "overclaims": {"type": "array", "maxItems": 8, "items": {"type": "string", "maxLength": 300}},
        "missing_evidence": {"type": "array", "maxItems": 8, "items": {"type": "string", "maxLength": 300}},
    },
}


def report_prompt(st, row, evidence):
    return "\n\n".join([
        "STEP: report",
        "== TARGET ==\n" + target_block(st),
        "== ROW ==\nid: %s\nwhere: %s\ntechnique: %s" % (row.get("id"), row.get("target"), row.get("technique")),
        "== EVIDENCE (harness-written) ==\n" + json.dumps(evidence, indent=1)[:12000],
    ])


def triage_prompt(st, report_md):
    return "\n\n".join([
        "STEP: triage",
        "== PROGRAM ==\n" + target_block(st),
        "== REPORT AS IT WOULD BE SUBMITTED ==\n" + report_md,
    ])
