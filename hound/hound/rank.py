"""rank — expected-value ordering of endpoints, so the cheap mechanical tests hit the likely-paid ones first.

score = enumerable ids + sensitive nouns + PII in responses + novelty. Pure heuristics, no model.
"""
import re

from . import shape

ID_WEIGHT = {"{int}": 3, "{email}": 2, "{hex}": 2, "{uuid}": 1, "{token}": 0}
SENSITIVE = re.compile(r"(user|account|profile|order|invoice|payment|billing|card|address|admin|export|"
                       r"document|file|upload|message|chat|report|token|key|secret|member|team|org|"
                       r"tenant|subscription|ticket|note|contact|employee|patient|transaction)", re.I)


def score(template, pii=False, new=False):
    path = template.split(" ", 2)[2]
    why = []
    s = 0
    for tok, w in ID_WEIGHT.items():
        if tok in path:
            s += w
            why.append("%s+%d" % (tok, w))
    hits = {m.lower() for m in SENSITIVE.findall(path)}
    if hits:
        s += min(3, len(hits)) * 2
        why.append("sensitive:%s" % ",".join(sorted(hits)[:3]))
    if pii:
        s += 2
        why.append("pii")
    if new:
        s += 2
        why.append("new")
    if not template.startswith(("GET", "HEAD")):
        s += 1
        why.append("write")
    return s, why


def endpoints(con, new_templates=()):
    """[{template, score, why, identities, count, pii}] highest score first."""
    rows = {}
    for r in con.execute("SELECT template, identity, url, resp_body FROM requests"):
        if shape.is_static(r["url"]):
            continue
        e = rows.setdefault(r["template"], {"template": r["template"], "identities": set(), "count": 0,
                                             "pii": False})
        e["identities"].add(r["identity"])
        e["count"] += 1
        if not e["pii"] and shape.has_pii(shape.leaves(r["resp_body"])):
            e["pii"] = True
    out = []
    for e in rows.values():
        e["score"], e["why"] = score(e["template"], e["pii"], e["template"] in new_templates)
        e["identities"] = sorted(e["identities"])
        out.append(e)
    return sorted(out, key=lambda e: (-e["score"], e["template"]))
