"""ui — terminal output. Color only on a TTY (and never with NO_COLOR)."""
import os
import sys

_TTY = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _c(code, s):
    return "\033[%sm%s\033[0m" % (code, s) if _TTY else s


def head(s):
    print(_c("1;36", "== " + s))


def step(s):
    print("  " + s)


def note(s):
    print(_c("2", "  " + s))


def good(s):
    print(_c("32", "  ✓ " + s))


def warn(s):
    print(_c("33", "  ! " + s))


def err(s):
    print(_c("31", "✗ " + s), file=sys.stderr)


PHASE_COLOR = {"DISARMED": "2", "ARMED": "31", "METHOD": "31", "RUNNING": "32", "REPORT": "34"}


def phase(p):
    return _c(PHASE_COLOR.get(p, "0") + ";1", p)
