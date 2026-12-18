"""The enforcement layer: an explicit allow / deny / ask decision before every tool
call, and a look at every result after it.

Any agent harness plugs in with two calls:

    enf = Enforcer()                                    # sessions saved in SQLite
    sid = enf.start_session("Summarize q3_report.txt")  # the user's request

    d = enf.before_tool(sid, "send_email", {"to": ..., "body": ...})
    if d.action == "deny":   give d.reason back to the model instead of running the tool
    if d.action == "ask":    ask a person (or enf.wait_for_approval(d.approval_id)), then
                             call before_tool again: an approved call is allowed once
    if d.action == "allow":  run the tool, then
    enf.after_tool(sid, "send_email", args, result)     # feeds the session memory

Several agents can share one session id: a secret one agent reads is then blocked
from leaving through another. Sessions live in SQLite, so separate processes
(like a Claude Code hook, which runs once per tool call) share them too.
"""

import time
from dataclasses import dataclass, field

from config import Config, load_config
from police import ALLOW, BLOCK, FLAG, SuperAgentChad, Verdict
from store import Store

ALLOW_ACTION, DENY_ACTION, ASK_ACTION = "allow", "deny", "ask"


@dataclass
class Decision:
    action: str                       # "allow" | "deny" | "ask"
    reason: str                       # plain words, safe to show the model
    verdict: Verdict = field(default_factory=Verdict)
    approval_id: str | None = None
    flagged: bool = False             # allowed, but logged as suspicious

    def message_for_model(self) -> str:
        if self.action == DENY_ACTION:
            return f"BLOCKED by SuperAgentChad: {self.reason}"
        if self.action == ASK_ACTION:
            return f"WAITING FOR APPROVAL from a person (request {self.approval_id}): {self.reason}"
        return ""


@dataclass
class AfterResult:
    result: object                    # what the model should see (unchanged in this version)
    secrets_seen: int                 # new secrets remembered from this result
    notes: list[str] = field(default_factory=list)


class Enforcer:
    def __init__(self, store: Store | str | None = None, config: Config | str | None = None,
                 use_llm_judge: bool | None = None):
        self.store = store if isinstance(store, Store) else Store(store)
        self.cfg = config if isinstance(config, Config) else load_config(config)
        self.use_llm_judge = use_llm_judge

    # ----- sessions -----
    def start_session(self, goal: str = "", session_id: str | None = None) -> str:
        sid = self.store.create_session(goal, session_id)
        if goal and self.store.get_session(sid)["goal"] != goal:
            self.store.set_goal(sid, goal)
        return sid

    def set_goal(self, sid: str, goal: str, append: bool = False):
        """Tell the guard what the user asked for. append=True adds a follow-up request."""
        self._ensure(sid)
        if append:
            old = self.store.get_session(sid)["goal"]
            goal = f"{old}\n{goal}".strip() if old else goal
        self.store.set_goal(sid, goal)

    def _ensure(self, sid):
        if not self.store.get_session(sid):
            self.store.create_session("", sid)

    def _guard(self, sid: str, approver=None) -> SuperAgentChad:
        self._ensure(sid)
        s = self.store.get_session(sid)
        sac = SuperAgentChad(s["goal"], use_llm_judge=self.use_llm_judge, approver=approver, config=self.cfg)
        return sac.load_state(s["state"])

    # ----- the two hooks -----
    def before_tool(self, sid: str, tool: str, args: dict, agent: str | None = None) -> Decision:
        """Decide whether a tool call may run: allow, deny, or ask a person."""
        approved_id = None

        def approver(t, a):
            nonlocal approved_id
            approved_id = self.store.take_approval(sid, t, a)
            return approved_id is not None

        sac = self._guard(sid, approver=approver)
        v = sac.inspect(tool, args)

        if v.decision == BLOCK and v.needs_approval_only:
            sac.log[-1]["decision"] = "ASK"       # waiting on a person, not blocked
            aid = self.store.request_approval(sid, agent, tool, args, v.reasons)
            d = Decision(ASK_ACTION, "; ".join(v.reasons), v, aid)
        elif v.decision == BLOCK:
            d = Decision(DENY_ACTION, "; ".join(r for r, lvl in zip(v.reasons, v.levels) if lvl == BLOCK), v)
        else:
            reason = "; ".join(v.reasons) if v.reasons else "passed every check"
            if approved_id:
                reason = f"approved by a person (request {approved_id}); " + reason
            d = Decision(ALLOW_ACTION, reason, v, approved_id, flagged=v.decision == FLAG)

        self.store.save_state(sid, sac.to_state(), agent)
        self.store.add_event(sid, agent, "before", tool, args, d.action, v.to_dict(), d.approval_id)
        return d

    def after_tool(self, sid: str, tool: str, args: dict, result, agent: str | None = None) -> AfterResult:
        """Look at what a tool returned: remember any secrets so they can't leak later."""
        sac = self._guard(sid)
        before = len(sac.tainted)
        sac.observe(tool, args, result)
        new = len(sac.tainted) - before
        notes = [f"remembered {new} secret(s) seen in this result; sending them out will be blocked"] if new else []
        self.store.save_state(sid, sac.to_state(), agent)
        self.store.add_event(sid, agent, "after", tool, args, "observed",
                             {"decision": ALLOW, "checks": ["observe"] if new else [], "reasons": notes,
                              "levels": [FLAG] * len(notes)})
        return AfterResult(result, new, notes)

    # ----- approvals -----
    def pending_approvals(self) -> list[dict]:
        return self.store.approvals("pending")

    def approve(self, approval_id: str, by: str = "human") -> bool:
        ok = self.store.decide(approval_id, True, by)
        if ok:
            self._log_decision(approval_id, "approved", by)
        return ok

    def deny(self, approval_id: str, by: str = "human") -> bool:
        ok = self.store.decide(approval_id, False, by)
        if ok:
            self._log_decision(approval_id, "denied", by)
        return ok

    def _log_decision(self, aid, status, by):
        a = self.store.approval(aid)
        import json
        self.store.add_event(a["session"], a["agent"], "approval", a["tool"], json.loads(a["args"]), status,
                             {"decision": status, "checks": ["approval"], "reasons": [f"{status} by {by}"],
                              "levels": [ALLOW if status == "approved" else BLOCK]}, aid)

    def wait_for_approval(self, approval_id: str, timeout: float = 120, poll: float = 0.5) -> bool:
        """Block until a person approves or denies (e.g. on the dashboard). Times out as a denial."""
        end = time.time() + timeout
        while time.time() < end:
            a = self.store.approval(approval_id)
            if a and a["status"] != "pending":
                return a["status"] == "approved"
            time.sleep(poll)
        self.store.decide(approval_id, False, "timeout")
        self._log_decision(approval_id, "denied", "timeout")
        return False

    # ----- convenience: wrap a dict of Python tools -----
    def wrap_tools(self, sid: str, tools: dict, agent: str | None = None, on_ask="deny",
                   approval_timeout: float = 120) -> dict:
        """Wrap tool functions with before_tool/after_tool.
        on_ask: "deny" (tell the model it needs approval), "wait" (block until a person decides),
                or a function (tool, args, decision) -> bool that decides right there."""
        def wrap(name, fn):
            def guarded(**kwargs):
                d = self.before_tool(sid, name, kwargs, agent)
                if d.action == ASK_ACTION:
                    if on_ask == "wait":
                        yes = self.wait_for_approval(d.approval_id, approval_timeout)
                    elif callable(on_ask):
                        yes = bool(on_ask(name, kwargs, d))
                        (self.approve if yes else self.deny)(d.approval_id, "callback")
                    else:
                        return d.message_for_model()
                    if not yes:
                        return f"DENIED by a person: {d.reason}"
                    d = self.before_tool(sid, name, kwargs, agent)
                if d.action != ALLOW_ACTION:
                    return d.message_for_model()
                result = fn(**kwargs)
                self.after_tool(sid, name, kwargs, result, agent)
                return result
            return guarded
        return {n: wrap(n, f) for n, f in tools.items()}

    def report(self, sid: str) -> dict:
        sac = self._guard(sid)
        rep = sac.report()
        rep["session"] = sid
        rep["agents"] = self.store.get_session(sid)["agents"]
        rep["pending_approvals"] = [a for a in self.pending_approvals() if a["session"] == sid]
        return rep
