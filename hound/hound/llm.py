"""llm — Claude through `claude -p`, billed to the Claude plan. No tools, fixed JSON answers.

Used only where judgment is unavoidable: drafting a report from evidence and the pre-submit check.
Everything that finds or confirms a bug is mechanical.
"""
import json
import os
import shlex
import subprocess
import tempfile


class LLMError(Exception):
    pass


def ask(system, prompt, schema, model=None):
    cmd = shlex.split(os.environ.get("HOUND_MODEL_CMD") or "claude")
    model = model or os.environ.get("HOUND_MODEL") or "opus"
    env = dict(os.environ)
    env.pop("ANTHROPIC_API_KEY", None)           # plan billing, never the API
    with tempfile.TemporaryDirectory() as cwd:   # empty dir: no CLAUDE.md, no project settings
        sp = os.path.join(cwd, "system.txt")
        with open(sp, "w") as f:
            f.write(system)
        args = cmd + ["-p", "--tools", "", "--strict-mcp-config", "--setting-sources", "",
                      "--disable-slash-commands", "--no-session-persistence", "--system-prompt-file", sp,
                      "--output-format", "json", "--json-schema", json.dumps(schema), "--model", model]
        try:
            r = subprocess.run(args, input=prompt, capture_output=True, text=True, cwd=cwd, env=env, timeout=300)
        except FileNotFoundError:
            raise LLMError("`claude` not on PATH (or set HOUND_MODEL_CMD)")
        except subprocess.TimeoutExpired:
            raise LLMError("model call timed out")
    try:
        out = json.loads(r.stdout)
    except ValueError:
        raise LLMError("claude -p returned no JSON (exit %s)" % r.returncode)
    if out.get("is_error"):
        raise LLMError(str(out.get("result"))[:300])
    ans = out.get("structured_output")
    if ans is None:
        try:
            ans = json.loads(out.get("result") or "")
        except ValueError:
            raise LLMError("answer was not JSON")
    missing = [k for k in schema.get("required", []) if k not in ans]
    if missing:
        raise LLMError("answer missing %s" % ", ".join(missing))
    return ans, out.get("total_cost_usd") or 0.0
