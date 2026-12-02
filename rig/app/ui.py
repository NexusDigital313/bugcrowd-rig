"""ui — console-style terminal output: [*] [+] [-] [!] status lines, a banner, plain option tables.

Color only on a TTY (or RIG_COLOR=1), never with NO_COLOR. Piped output keeps the same words and
prefixes without color, so logs and the selftest read the same.
"""
import itertools
import os
import random
import re
import shutil
import sys
import threading
import time

_TTY = (sys.stdout.isatty() or os.environ.get("RIG_COLOR") == "1") and not os.environ.get("NO_COLOR")
_ANSI = re.compile(r"\033\[[0-9;]*m")

C = {"dim": "2", "bold": "1", "blue": "1;34", "green": "1;32", "red": "1;31", "yellow": "1;33",
     "cyan": "36", "magenta": "1;35", "white": "1;37", "accent": "36", "amber": "1;33", "violet": "1;35"}
STATUS_COLOR = {"OPEN": "37", "TESTING": "36", "CANDIDATE": "35", "BLOCKED": "33",
                "CLOSED-safe": "2", "CLOSED-finding": "32"}
STATUS_ORDER = ["CLOSED-finding", "CANDIDATE", "TESTING", "OPEN", "BLOCKED", "CLOSED-safe"]
PHASE_COLOR = {"DISARMED": "2", "ARMED": "1;31", "METHOD": "1;33", "RUNNING": "1;32", "REPORT": "1;34"}

# event kind -> (prefix, prefix color, short verb)
TAG = {
    "probe": ("[*]", "blue", "probe"), "pass": ("[+]", "green", "probe"), "cand": ("[+]", "magenta", "cand"),
    "find": ("[+]", "green", "FINDING"), "safe": ("[-]", "dim", "safe"), "refute": ("[-]", "red", "refuted"),
    "block": ("[!]", "yellow", "blocked"), "scope": ("[-]", "red", "scope"), "bad": ("[!]", "yellow", "input"),
    "verify": ("[*]", "cyan", "verify"), "warn": ("[!]", "yellow", "warn"), "note": ("[*]", "dim", ""),
    "new": ("[*]", "cyan", "new row"),
}


def _c(code, s):
    return "\033[%sm%s\033[0m" % (code, s) if _TTY else s


def color(name, s):
    return _c(C.get(name, name), s)


def vlen(s):
    return len(_ANSI.sub("", s))


def width():
    return max(60, min(shutil.get_terminal_size((96, 24)).columns, 110))


def phase(p):
    return _c(PHASE_COLOR.get(p, "0"), p)


# ------------------------------------------------------------------------------- status lines
def info(s):
    print(color("blue", "[*]") + " " + s)


def good(s):
    print(color("green", "[+]") + " " + s.lstrip("✓ ").strip())


def bad(s):
    print(color("red", "[-]") + " " + s)


def warn(s):
    print(color("yellow", "[!]") + " " + s.strip())


def note(s):
    print(color("blue", "[*]") + " " + color("dim", s.strip()))


def step(s):
    info(s.strip())


def err(s):
    print(color("red", "[-]") + " " + s, file=sys.stderr)


def head(s):
    print(color("blue", "[*]") + " " + color("bold", s))


def setting(name, value):
    """`NAME => value`, the console way of saying a setting changed."""
    print("%s => %s" % (color("bold", name), value))


def row(rid, kind, msg):
    pre, col, verb = TAG.get(kind, ("[*]", "blue", kind))
    print("%s %s %s %s" % (color(col, pre), color("bold", "%-10s" % rid), color(col, "%-8s" % verb), msg))


# ------------------------------------------------------------------------------- tables
def section(title):
    print()
    print(color("bold", title))
    print(color("bold", "=" * vlen(title)))
    print()


def table(headers, rows, indent=3):
    """Plain aligned columns with a dashed rule under the headers."""
    cols = len(headers)
    w = [vlen(h) for h in headers]
    for r in rows:
        for i in range(cols):
            w[i] = max(w[i], vlen(str(r[i])))
    pad = " " * indent

    def line(cells):
        out = []
        for i, c in enumerate(cells):
            c = str(c)
            out.append(c + " " * (w[i] - vlen(c)) if i < cols - 1 else c)
        return pad + "  ".join(out)

    print(line([color("bold", h) for h in headers]))
    print(line(["-" * vlen(h) for h in headers]))
    for r in rows:
        print(line(r))
    print()


def bar(counts, cells=40):
    total = sum(counts.values())
    if not _TTY:
        return " ".join("%s %d" % (k, counts[k]) for k in STATUS_ORDER if counts.get(k)) or "(empty)"
    if not total:
        return color("dim", "." * cells)
    out = ""
    for k in [k for k in STATUS_ORDER if counts.get(k)]:
        out += _c(STATUS_COLOR[k], "#" * max(1, round(counts[k] / total * cells)))
    return out


def legend(counts):
    return "  ".join(_c(STATUS_COLOR[k], "%s %d" % (k, counts[k])) for k in STATUS_ORDER if counts.get(k))


def meter(n, cap, cells=20):
    if not _TTY:
        return "%d / %d" % (n, cap)
    fill = min(cells, round(n / cap * cells)) if cap else 0
    col = "green" if n < cap * 0.7 else "yellow" if n < cap else "red"
    return "[" + color(col, "|" * fill) + " " * (cells - fill) + "] %d/%d" % (n, cap)


def box(title, lines, accent=None):
    """Kept for callers that print a block of lines under a title."""
    section(title)
    for ln in lines:
        print("   " + ln)
    print()


# ------------------------------------------------------------------------------- banner
_ART = [
    [r"   ██▀███   ██▓  ▄████ ",
     r"  ▓██ ▒ ██▒▓██▒ ██▒ ▀█▒",
     r"  ▓██ ░▄█ ▒▒██▒▒██░▄▄▄░",
     r"  ▒██▀▀█▄  ░██░░▓█  ██▓",
     r"  ░██▓ ▒██▒░██░░▒▓███▀▒",
     r"  ░ ▒▓ ░▒▓░░▓   ░▒   ▒ "],
    [r"   _____  _____  _____ ",
     r"  |  __ \|_   _|/ ____|",
     r"  | |__) | | | | |  __ ",
     r"  |  _  /  | | | | |_ |",
     r"  | | \ \ _| |_| |__| |",
     r"  |_|  \_\_____|\_____|"],
]
_TAGLINES = ["plain code drives. the model only answers.", "no shell. no hooks. no drift.",
             "a row closes on evidence, not on vibes.", "stop at proof of concept.",
             "the oracle decides, not the narrator."]


def _model_name():
    return os.environ.get("RIG_MODEL") or "opus"


def banner(methods=0, surfaces=0, version="0.2"):
    if not _TTY:
        return
    art = random.choice(_ART)
    for ln in art:
        print(color("red", ln))
    print()
    inner = 44
    for lead, text in (("       =[ ", color("yellow", "rig v%s" % version)),
                       ("+ -- --=[ ", "%d methods · %d oracles" % (methods, surfaces)),
                       ("+ -- --=[ ", "model: no tools · plan billing · %s" % _model_name()),
                       ("+ -- --=[ ", "scope, rate cap, verify gate: enforced in code")):
        print(lead + text + " " * max(1, inner - vlen(text)) + "]")
    print()
    print(color("dim", "  " + random.choice(_TAGLINES)))
    print()


# ------------------------------------------------------------------------------- spinner
class thinking:
    """`with ui.thinking("D1"):` shows a spinner on a TTY while a model call runs."""
    FRAMES = "|/-\\"

    def __init__(self, label):
        self.label = label
        self._stop = threading.Event()
        self._t = None

    def _spin(self):
        t0 = time.time()
        for f in itertools.cycle(self.FRAMES):
            if self._stop.wait(0.1):
                break
            sys.stdout.write("\r%s %s %s" % (color("blue", "[%s]" % f), color("bold", "%-10s" % self.label),
                                             color("dim", "thinking %.0fs" % (time.time() - t0))))
            sys.stdout.flush()
        sys.stdout.write("\r" + " " * 40 + "\r")
        sys.stdout.flush()

    def __enter__(self):
        if _TTY and sys.stdout.isatty():
            self._t = threading.Thread(target=self._spin, daemon=True)
            self._t.start()
        return self

    def __exit__(self, *a):
        if self._t:
            self._stop.set()
            self._t.join()
        return False
