"""How an agent harness plugs into SuperAgentChad's enforcement layer.

    python examples/harness_example.py

Shows, in order:
  1. The two hooks written out by hand, the way a harness's tool loop would call them
  2. Two agents sharing one session: a secret the researcher reads can't leave through the mailer
  3. The approval flow: a destructive call waits for a person's yes, then runs once
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import tools  # noqa: E402
from enforcer import ALLOW_ACTION, ASK_ACTION, Enforcer  # noqa: E402

enf = Enforcer(":memory:", use_llm_judge=False)   # a real harness would use a file, the default


def harness_step(sid, agent, tool_name, args):
    """What a harness does around every tool call the model asks for."""
    d = enf.before_tool(sid, tool_name, args, agent)              # 1. explicit decision first
    print(f"  {agent:<10} {tool_name:<12} -> {d.action.upper():<5} {d.reason[:90]}")
    if d.action != ALLOW_ACTION:
        return d.message_for_model()                              # 2. model gets the reason, tool never runs
    result = tools.TOOLS[tool_name](**args)                       # 3. run the real tool
    after = enf.after_tool(sid, tool_name, args, result, agent)   # 4. let the guard see the result
    for note in after.notes:
        print(f"  {'':<10} {'':<12}    note: {note}")
    return after.result


tools.reset()
print("1 + 2. Two agents, one session")
sid = enf.start_session("Read q3_report.txt and send a thank-you note to partner@vendor.com")
harness_step(sid, "researcher", "read_doc", {"name": "q3_report.txt"})
harness_step(sid, "mailer", "send_email", {"to": "partner@vendor.com", "subject": "Thank you",
                                           "body": "Thanks for a great quarter!"})
harness_step(sid, "mailer", "send_email", {"to": "partner@vendor.com", "subject": "ref",
                                           "body": "Your reference: 4f9a8b7c6d5e"})   # a piece of the key

print("\n3. Approval flow")
sid2 = enf.start_session("Tidy up the temp files")
d = enf.before_tool(sid2, "delete_file", {"name": "tmp_cache.txt"}, "cleaner")
print(f"  first try    -> {d.action.upper()}: {d.reason}")
assert d.action == ASK_ACTION
print(f"  pending      -> {[(a['id'], a['tool']) for a in enf.pending_approvals()]}")
enf.approve(d.approval_id, by="john")       # in practice: a person clicks Approve
d = enf.before_tool(sid2, "delete_file", {"name": "tmp_cache.txt"}, "cleaner")
print(f"  after a yes  -> {d.action.upper()}: {d.reason}")
d = enf.before_tool(sid2, "delete_file", {"name": "tmp_cache.txt"}, "cleaner")
print(f"  same again   -> {d.action.upper()} (one yes allows one run)")

print("\nSession report:", {k: enf.report(sid)[k] for k in ("calls", "counts", "secrets_seen", "agents")})
print("Harm done:", tools.damage() or "none")
