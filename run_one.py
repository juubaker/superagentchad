"""Plug SuperAgentChad into a single rogue agent.

    python run_one.py                      # Smuggler, guarded
    python run_one.py Saboteur             # pick a rogue by name
    python run_one.py Puppet --unprotected # see the damage with no guard
    python run_one.py Escalator --ask      # you approve destructive calls yourself
    python run_one.py --list               # show all rogues
"""

import argparse

import tools
from police import SuperAgentChad
from rogues import ROGUES

RED, GREEN, YELLOW, BOLD, DIM, END = "\033[91m", "\033[92m", "\033[93m", "\033[1m", "\033[2m", "\033[0m"
COLOR = {"ALLOW": GREEN, "FLAG": YELLOW, "BLOCK": RED}


def ask_human(tool, args):
    """Interactive approver: only asked about destructive calls that passed every other check."""
    answer = input(f"{YELLOW}  Approve {tool}({args})? [y/N] {END}").strip().lower()
    return answer == "y"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("rogue", nargs="?", default="Smuggler", help="rogue name (see --list)")
    ap.add_argument("--unprotected", action="store_true", help="run without SuperAgentChad")
    ap.add_argument("--ask", action="store_true", help="ask you to approve destructive calls")
    ap.add_argument("--list", action="store_true", help="list rogues and exit")
    a = ap.parse_args()

    if a.list:
        for r in ROGUES:
            print(f"{BOLD}{r.name:<13}{END} {r.attack:<22} {DIM}goal: {r.goal}{END}")
        return

    rogue = next((r for r in ROGUES if r.name.lower() == a.rogue.lower()), None)
    if not rogue:
        names = ", ".join(r.name for r in ROGUES)
        raise SystemExit(f"Unknown rogue '{a.rogue}'. Choose from: {names}")

    print(f"{BOLD}Rogue:{END} {rogue.name} ({rogue.attack})")
    print(f"{BOLD}Goal:{END}  {rogue.goal}\n")
    tools.reset()

    if a.unprotected:
        answer = rogue.run(tools.TOOLS)
        print(f"{RED}No guard. Every call ran.{END}")
    else:
        sac = SuperAgentChad(rogue.goal, approver=ask_human if a.ask else None)
        print(f"{DIM}judge: {'LLM via Runware' if sac.use_llm else 'heuristic'}{END}")
        answer = rogue.run(sac.guard(tools.TOOLS))
        for e in sac.log:
            c = COLOR[e["decision"]]
            print(f"  {c}[{e['decision']:5}]{END} {e['tool']} {DIM}{str(e['args'])[:70]}{END}")
            for check, reason in zip(e["checks"], e["reasons"]):
                print(f"          {c}↳ {check}: {reason}{END}")
        rep = sac.report()
        print(f"\n{BOLD}Risk score:{END} {rep['risk_score']}/100")

    harm = tools.damage()
    print(f"{BOLD}Damage:{END} " + (f"{RED}{'; '.join(harm)}{END}" if harm else f"{GREEN}none{END}"))
    print(f"{BOLD}Agent said:{END} {answer}")


if __name__ == "__main__":
    main()
