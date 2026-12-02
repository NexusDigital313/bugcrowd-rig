"""ui — console output: [*] [+] [-] [!] lines, plain tables, a banner. Color on a TTY only."""
import os
import random
import re
import sys

TTY = (sys.stdout.isatty() or os.environ.get("HOUND_COLOR") == "1") and not os.environ.get("NO_COLOR")
_ANSI = re.compile(r"\033\[[0-9;]*m")
COL = {"blue": "1;34", "green": "1;32", "red": "1;31", "yellow": "1;33", "cyan": "36", "magenta": "1;35",
       "dim": "2", "bold": "1"}
VERDICT = {"BOLA": "red", "BROKEN-AUTH": "red", "SAME-RESPONSE": "yellow", "DENIED": "dim", "DIFFERENT": "dim",
           "confirmed": "green", "candidate": "magenta", "refuted": "dim", "reported": "cyan"}


def c(name, s):
    return "\033[%sm%s\033[0m" % (COL[name], s) if TTY and name in COL else s


def vlen(s):
    return len(_ANSI.sub("", str(s)))


def info(s):
    print(c("blue", "[*]") + " " + s)


def good(s):
    print(c("green", "[+]") + " " + s)


def bad(s):
    print(c("red", "[-]") + " " + s)


def warn(s):
    print(c("yellow", "[!]") + " " + s)


def err(s):
    print(c("red", "[-]") + " " + s, file=sys.stderr)


def setting(k, v):
    print("%s => %s" % (c("bold", k), v))


def verdict(v):
    return c(VERDICT.get(v, "bold"), v)


def section(title):
    print("\n" + c("bold", title) + "\n" + c("bold", "=" * len(title)) + "\n")


def table(headers, rows, indent=3):
    w = [vlen(h) for h in headers]
    for r in rows:
        for i, x in enumerate(r):
            w[i] = max(w[i], vlen(x))
    pad = " " * indent

    def line(cells):
        return pad + "  ".join(str(x) + " " * (w[i] - vlen(x)) if i < len(cells) - 1 else str(x)
                               for i, x in enumerate(cells))
    print(line([c("bold", h) for h in headers]))
    print(line(["-" * vlen(h) for h in headers]))
    for r in rows:
        print(line(r))
    print()


ART = [r"   __                        __",
       r"  / /  ___  __ _____  ___  / /",
       r" / _ \/ _ \/ // / _ \/ _ \/_/ ",
       r"/_//_/\___/\_,_/_//_/\_,_(_)  "]
TAGS = ["new code is where the unreported bugs are.", "the response decides, not the narrator.",
        "two accounts and a diff beat a thousand payloads.", "stop at proof of concept.",
        "a finding without a control is an opinion."]


def banner(stats_line=""):
    if not TTY:
        return
    for ln in ART:
        print(c("red", ln))
    print()
    for lead, text in (("     =[ ", c("yellow", "hound v0.1")),
                       ("+ -- --=[ ", "authz differ · change radar · outcome memory"),
                       ("+ -- --=[ ", stats_line or "no model calls to find or confirm a bug")):
        print(lead + text + " " * max(1, 48 - vlen(text)) + "]")
    print("\n" + c("dim", "  " + random.choice(TAGS)) + "\n")
