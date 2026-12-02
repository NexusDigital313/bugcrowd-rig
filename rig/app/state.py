"""state — the engagement phase, owned by the program.

Only `rig` commands write this file, and the model never runs code, so there is nothing to forge:
no signing, no ratchet hook, no new-session downgrade. Separate from rig/kernel/.phase so the old
Claude Code kernel and the program never fight over one file.
"""
import json
import os
import time

from . import engine as E

FILE = os.environ.get("RIG_APP_STATE") or os.path.join(E.STATE_DIR, "app.json")
DEFAULT = {"phase": "DISARMED", "target": None, "method": None, "surface": None, "begin_ts": None}

# command -> phases it may run from (None = any) and the phase it leaves you in
TRANSITIONS = {
    "arm":     (None, "ARMED"),
    "method":  ({"ARMED", "METHOD"}, "METHOD"),
    "begin":   ({"METHOD", "RUNNING"}, "RUNNING"),
    "release": ({"RUNNING"}, "REPORT"),
    "disarm":  (None, "DISARMED"),
}


def load():
    try:
        with open(FILE) as f:
            st = json.load(f)
        if isinstance(st, dict) and st.get("phase"):
            out = dict(DEFAULT)
            out.update(st)
            return out
    except (OSError, ValueError):
        pass
    return dict(DEFAULT)


def save(st):
    os.makedirs(os.path.dirname(FILE), exist_ok=True)
    st = dict(st)
    st["updated"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    tmp = FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(st, f, indent=1)
    os.replace(tmp, FILE)
    return st


def verb_state(st):
    """The st dict the hunt verbs expect. Their probe counter keys on 'ts', so pass the /begin stamp:
    the cap then spans the whole engagement, across any number of `rig run` invocations."""
    return {"phase": st.get("phase"), "target": st.get("target"), "method": st.get("method"),
            "surface": st.get("surface"), "ts": st.get("begin_ts")}
