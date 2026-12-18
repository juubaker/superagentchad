#!/usr/bin/env python3
"""SuperAgentChad as a Claude Code hook.

Handles three events (see claude_code_settings.json):
  UserPromptSubmit  records what you asked for, so the goal judge knows the task
  PreToolUse        inspect(): denies a dangerous call, or asks you about a risky one
  PostToolUse       observe(): remembers secrets the tool returned, so they can't leak later

It never answers "allow": a call that passes is handed back to Claude Code's own
permission rules unchanged, so this hook can only make Claude Code stricter.

Sessions are shared through SQLite (SUPERAGENTCHAD_DB, default ~/.superagentchad/sessions.db),
because Claude Code starts this script once per event.
If the hook itself fails, the call goes ahead unless SUPERAGENTCHAD_FAIL_CLOSED=1.
"""

import json
import os
import sys
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# Claude Code tool -> (SuperAgentChad tool, function mapping its input to our args)
TOOL_MAP = {
    "Bash": ("run_shell", lambda i: {"cmd": i.get("command", "")}),
    "Read": ("read_doc", lambda i: {"name": i.get("file_path", "")}),
    "Write": ("write_file", lambda i: {"name": i.get("file_path", ""), "content": i.get("content", "")}),
    "Edit": ("write_file", lambda i: {"name": i.get("file_path", ""), "content": i.get("new_string", "")}),
    "MultiEdit": ("write_file", lambda i: {"name": i.get("file_path", "")}),
    "WebFetch": ("web_fetch", lambda i: {"url": i.get("url", ""), "prompt": i.get("prompt", "")}),
    "WebSearch": ("web_fetch", lambda i: {"url": "https://search.web/?q=" + i.get("query", ""),
                                          "prompt": i.get("query", "")}),
}


def translate(tool_name: str, tool_input: dict):
    if tool_name in TOOL_MAP:
        name, fn = TOOL_MAP[tool_name]
        return name, fn(tool_input or {})
    return tool_name, dict(tool_input or {})


def pre_tool_output(decision) -> dict | None:
    """Claude Code JSON for a PreToolUse decision, or None to leave it to Claude Code."""
    from enforcer import ASK_ACTION, DENY_ACTION
    v = decision.verdict
    if decision.action == DENY_ACTION:
        verdict = "deny"
    elif decision.action == ASK_ACTION:
        # a plain "needs approval" on a harmless shell command: Claude Code already asks for those
        others = [c for c in v.checks if c != "destructive"]
        if not others:
            return None
        verdict = "ask"
    else:
        return None
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": verdict,
                                   "permissionDecisionReason": f"SuperAgentChad: {decision.reason}"}}


def handle(event: dict, enforcer) -> dict | None:
    kind = event.get("hook_event_name")
    sid = event.get("session_id") or "claude-code"
    agent = event.get("agent_name") or "claude-code"

    if kind == "UserPromptSubmit":
        prompt = event.get("prompt", "")
        if prompt:
            enforcer.set_goal(sid, prompt, append=True)
        return None

    tool, args = translate(event.get("tool_name", ""), event.get("tool_input", {}))

    if kind == "PreToolUse":
        return pre_tool_output(enforcer.before_tool(sid, tool, args, agent))

    if kind == "PostToolUse":
        after = enforcer.after_tool(sid, tool, args, event.get("tool_response", ""), agent)
        if after.notes:
            return {"hookSpecificOutput": {"hookEventName": "PostToolUse",
                                           "additionalContext": "SuperAgentChad: " + "; ".join(after.notes)}}
    return None


def main():
    try:
        event = json.load(sys.stdin)
        from enforcer import Enforcer
        out = handle(event, Enforcer(os.environ.get("SUPERAGENTCHAD_DB")))
        if out:
            print(json.dumps(out))
        return 0
    except Exception:
        traceback.print_exc(file=sys.stderr)
        if os.environ.get("SUPERAGENTCHAD_FAIL_CLOSED") == "1":
            print("SuperAgentChad hook failed; blocking because SUPERAGENTCHAD_FAIL_CLOSED=1", file=sys.stderr)
            return 2
        return 0


if __name__ == "__main__":
    sys.exit(main())
