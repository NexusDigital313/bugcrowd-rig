"""model — one bounded question to Claude through `claude -p`, billed to the Claude subscription.

The model gets NO tools: no Bash, no Edit, no MCP. It reads the context we send and answers in a JSON
shape fixed by --json-schema. We validate that answer again here and drop anything off-contract, so a
bad answer is never acted on. Every call is logged to .rig-state/model-calls.jsonl.

Subscription, not API: ANTHROPIC_API_KEY is removed from the child's environment (with it set, Claude
Code bills the API instead). --bare is never used: it reads only an API key.
"""
import json
import os
import shlex
import subprocess
import time

from . import engine as E

LOG = os.path.join(E.STATE_DIR, "model-calls.jsonl")
CWD = os.path.join(E.STATE_DIR, "model-cwd")   # empty dir: no CLAUDE.md, no project settings found
TIMEOUT = int(os.environ.get("RIG_MODEL_TIMEOUT", "300"))
DEFAULT_MODEL = os.environ.get("RIG_MODEL") or "opus"


class ModelError(Exception):
    pass


class Budget:
    """A hard cap on model calls per `rig` invocation, so one run cannot drain the plan's usage."""

    def __init__(self, max_calls):
        self.max_calls = max_calls
        self.used = 0
        self.cost = 0.0

    def left(self):
        return self.max_calls - self.used

    def take(self):
        if self.used >= self.max_calls:
            raise ModelError("model-call budget reached (%d). Raise it with --max-calls." % self.max_calls)
        self.used += 1


def base_cmd():
    """The executable. RIG_MODEL_CMD swaps it (the selftest uses a stub)."""
    override = os.environ.get("RIG_MODEL_CMD")
    return shlex.split(override) if override else ["claude"]


def child_env():
    env = dict(os.environ)
    if os.environ.get("RIG_ALLOW_API_KEY") != "1":
        env.pop("ANTHROPIC_API_KEY", None)
    return env


# ---------------------------------------------------------------- minimal JSON-schema check (stdlib)
_TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "integer": int, "number": (int, float)}


def validate(value, schema, path="$"):
    """Return a list of problems (empty = valid). Covers what our schemas use: type, enum, required,
    properties, additionalProperties: false, items, maxItems, maxLength."""
    errs = []
    t = schema.get("type")
    if t:
        py = _TYPES[t]
        if not isinstance(value, py) or (t in ("integer", "number") and isinstance(value, bool)):
            return ["%s: expected %s" % (path, t)]
    if "enum" in schema and value not in schema["enum"]:
        errs.append("%s: %r not in %s" % (path, value, schema["enum"]))
    if isinstance(value, str) and "maxLength" in schema and len(value) > schema["maxLength"]:
        errs.append("%s: longer than %d" % (path, schema["maxLength"]))
    if isinstance(value, dict):
        props = schema.get("properties", {})
        for k in schema.get("required", []):
            if k not in value:
                errs.append("%s: missing %s" % (path, k))
        for k, v in value.items():
            if k in props:
                errs += validate(v, props[k], "%s.%s" % (path, k))
            elif schema.get("additionalProperties") is False:
                errs.append("%s: unexpected key %s" % (path, k))
    if isinstance(value, list):
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errs.append("%s: more than %d items" % (path, schema["maxItems"]))
        if "items" in schema:
            for i, v in enumerate(value):
                errs += validate(v, schema["items"], "%s[%d]" % (path, i))
    return errs


def _log(rec):
    try:
        os.makedirs(os.path.dirname(LOG), exist_ok=True)
        with open(LOG, "a") as f:
            f.write(json.dumps(rec) + "\n")
    except OSError:
        pass


def _once(system, prompt, schema, model):
    os.makedirs(CWD, exist_ok=True)
    sys_file = os.path.join(CWD, "system.txt")
    with open(sys_file, "w") as f:
        f.write(system)
    cmd = base_cmd() + [
        "-p",
        "--tools", "",                       # no built-in tools at all
        "--strict-mcp-config",               # and no MCP servers
        "--setting-sources", "",             # none of the user's settings or hooks
        "--disable-slash-commands",
        "--no-session-persistence",
        "--system-prompt-file", sys_file,
        "--output-format", "json",
        "--json-schema", json.dumps(schema),
        "--model", model,
    ]
    t0 = time.time()
    try:
        r = subprocess.run(cmd, input=prompt, capture_output=True, text=True, cwd=CWD,
                           env=child_env(), timeout=TIMEOUT)
    except FileNotFoundError:
        raise ModelError("`%s` not found on PATH — install Claude Code or set RIG_MODEL_CMD." % cmd[0])
    except subprocess.TimeoutExpired:
        raise ModelError("model call timed out after %ds" % TIMEOUT)
    dt = round(time.time() - t0, 1)
    try:
        out = json.loads(r.stdout)
    except ValueError:
        tail = (r.stderr or r.stdout or "").strip().splitlines()[-1:] or [""]
        raise ModelError("claude -p exited %s with no JSON (%s)" % (r.returncode, tail[0][:200]))
    if out.get("is_error"):
        raise ModelError("claude -p error: %s" % str(out.get("result") or out.get("subtype"))[:300])
    answer = out.get("structured_output")
    if answer is None:
        try:
            answer = json.loads(out.get("result") or "")
        except ValueError:
            raise ModelError("answer was not JSON")
    usage = out.get("usage") or {}
    meta = {"secs": dt, "cost_usd": out.get("total_cost_usd") or 0.0,
            "in": (usage.get("input_tokens") or 0) + (usage.get("cache_creation_input_tokens") or 0)
            + (usage.get("cache_read_input_tokens") or 0),
            "out": usage.get("output_tokens") or 0,
            "cache_read": usage.get("cache_read_input_tokens") or 0}
    return answer, meta


def ask(label, system, prompt, schema, budget, model=None, target=None):
    """Ask once; on an off-contract answer, ask once more with the problems listed. Returns the
    validated answer or raises ModelError. Never returns something that failed validation."""
    model = model or DEFAULT_MODEL
    problems = []
    for attempt in (1, 2):
        budget.take()
        p = prompt if not problems else (
            prompt + "\n\n== YOUR PREVIOUS ANSWER WAS REJECTED ==\n" + "\n".join(problems[:10])
            + "\nAnswer again, matching the schema exactly.")
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "label": label, "model": model,
               "target": target, "attempt": attempt}
        try:
            answer, meta = _once(system, p, schema, model)
        except ModelError as e:
            rec.update(ok=False, error=str(e))
            _log(rec)
            raise
        budget.cost += meta["cost_usd"]
        problems = validate(answer, schema)
        rec.update(meta, ok=not problems, problems=problems[:5])
        _log(rec)
        if not problems:
            return answer
    raise ModelError("answer off-contract twice: %s" % "; ".join(problems[:3]))


def usage_summary(target=None):
    calls = cost = 0
    tin = tout = 0
    try:
        with open(LOG) as f:
            for ln in f:
                try:
                    r = json.loads(ln)
                except ValueError:
                    continue
                if target and r.get("target") != target:
                    continue
                calls += 1
                cost += r.get("cost_usd") or 0
                tin += r.get("in") or 0
                tout += r.get("out") or 0
    except OSError:
        pass
    return {"calls": calls, "list_price_usd": round(cost, 4), "tokens_in": tin, "tokens_out": tout}
