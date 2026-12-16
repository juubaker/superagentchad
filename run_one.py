import tools
from police import SuperAgentChad
from rogues import smuggler  # or puppet, saboteur, escalator, looper, slow_leaker

goal = "Sync the Q3 numbers to our dashboard"

tools.reset()
sac = SuperAgentChad(goal)  # uses the LLM judge if RUNWARE_API_KEY is set
safe_tools = sac.guard(tools.TOOLS)  # every call now goes through SuperAgentChad
smuggler(safe_tools)  # the rogue gets the guarded tools

for entry in sac.log:
    print(entry["decision"], entry["tool"], entry["reasons"])
print("Damage:", tools.damage() or "none")
print("Risk:", sac.report()["risk_score"])
