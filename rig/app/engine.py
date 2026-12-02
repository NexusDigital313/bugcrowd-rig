"""engine — the rig's existing verbs, used as a plain library.

hunt_mcp.py's verb functions take (args, st) and do all the real enforcement: scope resolution, the
probe rate cap, the oracle dispatch, the ledger rules, the verify gate. The MCP server wrapped them in
JSON-RPC for Claude Code; the program calls them directly instead. Nothing here re-implements a rule.
"""
import inspect
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
RIG = os.path.dirname(HERE)
for _p in (os.path.join(RIG, "mcp"), os.path.join(RIG, "kernel")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import hunt_mcp as H  # noqa: E402
import phaselib as PL  # noqa: E402

REPO = H.REPO
STATE_DIR = H.STATE_DIR
SURFACE = dict(PL.SURFACE)          # method -> oracle surface (the one list)
METHODS = sorted(SURFACE)
BLOCK_CATEGORIES = dict(H.BLOCK_CATEGORIES)


def call(verb, args, st):
    """Run one hunt verb. Never raises: a verb crash comes back as {"error": ...}."""
    fn = H.VERBS["hunt_" + verb][0]
    try:
        return fn(dict(args or {}), dict(st))
    except Exception as e:  # the verb layer fails closed; so do we
        return {"error": "%s: %s" % (type(e).__name__, e)}


def event(target, record):
    H.event(target, "APP " + record)


def target_dir(target):
    return os.path.join(REPO, "targets", target)


def ledger(st):
    """(path, header, rows) for the armed target+surface. header is None when the ledger is missing."""
    path = H.ledger_path(st)
    header, rows = H.read_ledger(path)
    return path, header, rows


def read_verdict(bundle_rel):
    return H._read_verdict(bundle_rel)


def _probe_props():
    for t in H.tool_schema():
        if t["name"] == "hunt_probe":
            return t["inputSchema"]["properties"]
    return {}


PROBE_PROPS = _probe_props()


def probe_keys(surface):
    """The probe arguments this surface's oracle builder actually reads, from the builder's own source,
    so the list cannot drift from hunt_mcp. 'row' and 'label' are always set by the program."""
    builder = H.BUILDERS.get(surface)
    if builder is None:
        return {}
    try:
        src = inspect.getsource(builder)
    except (OSError, TypeError):
        src = ""
    used = set(re.findall(r'"(\w+)"', src))
    return {k: v for k, v in PROBE_PROPS.items() if k in used and k not in ("row", "label")}
