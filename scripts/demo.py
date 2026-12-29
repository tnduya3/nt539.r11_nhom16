import argparse
import json
import subprocess
from pathlib import Path
from src.agents.firewall_agent import run_agent

ROOT = Path(__file__).resolve().parents[1]

ap = argparse.ArgumentParser(description="Live demo of the AI Firewall Agent on one policy.")
ap.add_argument("policy_id", nargs="?", default="P65", help="Policy ID to run (default: P65)")
ap.add_argument("--data", type=Path, default=ROOT / "data" / "policies.json", help="Path to policies JSON file")
ap.add_argument("--max-iters", type=int, default=3)
args = ap.parse_args()

policies = json.loads(args.data.read_text(encoding="utf-8"))
pol = next(p for p in policies if p["policy_id"] == args.policy_id)

print(f"\n=== DEMO LIVE: {pol['policy_id']} ({pol['category']}) ===")
print("Default policy:", pol["default_policy"])
if pol.get("network_context"):
    print("Network ctx  :", pol["network_context"])
if pol["existing_rules"]:
    print("Rule hien co :", pol["existing_rules"])
print("Yeu cau      :", pol["natural_language"])

res = run_agent(pol, max_iters=args.max_iters)
print("\n[1] Xung dot phat hien:", res["conflicts"] or "Khong co")
print(f"[2] Tap rule cuoi cung (sau {res['iterations']} vong):")
for r in res["generated_rules"]:
    print(" ", r)
print("[3] Kiem chung Namespace (validation_tests):", res.get("verification_status"))
print("\n[4] Bang iptables thuc te trong ns_fw:")
subprocess.run(["ip", "netns", "exec", "ns_fw", "iptables", "-L", "FORWARD", "-n", "-v"])
