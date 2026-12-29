import argparse
import json
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from src.agents.firewall_agent import run_agent
from src.agents.llm_client import call_llm, extract_json
from src.tools.netns_verifier import verify_policy
from src.tools.packet_generator import generate_packets_from_rules

DEFAULT_NETWORK_CONTEXT: Dict[str, str] = {
    "office_lan": "10.0.1.0/24",
    "branch_net": "10.0.2.0/22",
    "finance_vlan": "10.0.3.0/24",
    "web_dmz": "192.168.10.10",
    "db_server": "192.168.20.5",
}

DEFAULT_EXISTING_RULES: List[str] = [
    "iptables -A FORWARD -s 10.0.2.0/22 -d 192.168.20.5 -p tcp --dport 5432 -j DROP",
    "iptables -A FORWARD -s 10.0.1.0/24 -d 192.168.10.10 -p tcp --dport 80 -j ACCEPT",
]


def infer_default_policy(query: str) -> Tuple[str, str]:
    """Ask the LLM to infer FORWARD default policy (DROP or ACCEPT) from the query."""
    prompt = f"""Xac dinh default policy phu hop nhat cho chain FORWARD cua Linux iptables tu yeu cau sau:
"{query}"

Quy tac:
- Neu yeu cau kieu whitelist ("chi cho phep", "cho phep X den Y", "only allow", "allow X") -> chon "DROP".
- Neu yeu cau kieu blacklist ("mac dinh cho phep", "chan X", "default allow", "block X" ma khong gioi han chi cho phep) -> chon "ACCEPT".
- Neu mo ho -> chon "DROP" (an toan theo nguyen tac least privilege).

Chi tra ve DUY NHAT mot JSON:
{{"default_policy": "DROP" hoac "ACCEPT", "reason": "ly do ngan gon"}}
"""
    try:
        parsed = extract_json(call_llm(prompt))
        dp = str(parsed.get("default_policy", "DROP")).upper().strip()
        if dp not in ("ACCEPT", "DROP"):
            dp = "DROP"
        return dp, str(parsed.get("reason", "")).strip()
    except Exception as e:
        return "DROP", f"Fallback DROP (khong suy doan duoc: {e})"


def load_existing_rules(path: Optional[Path]) -> List[str]:
    if path is None:
        return list(DEFAULT_EXISTING_RULES)
    rules = []
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            rules.append(s)
    return rules


def load_network_context(path: Optional[Path]) -> Dict[str, str]:
    if path is None:
        return dict(DEFAULT_NETWORK_CONTEXT)
    return json.loads(path.read_text(encoding="utf-8"))


def run_query_pipeline(
    query: str,
    existing_rules: List[str],
    network_context: Dict[str, str],
    default_policy: Optional[str] = None,
    max_iters: int = 3,
    max_packets: int = 8,
    skip_netns: bool = False,
) -> Dict:
    """Run the full query-only pipeline: infer default policy -> agent -> self-check packets."""
    if default_policy:
        dp, dp_reason = default_policy.upper(), "User override (--default-policy)"
    else:
        dp, dp_reason = infer_default_policy(query)

    policy = {
        "policy_id": "LIVE",
        "category": "interactive",
        "default_policy": dp,
        "network_context": network_context,
        "existing_rules": existing_rules,
        "natural_language": query,
        "validation_tests": [],
    }
    agent_res = run_agent(policy, max_iters=max_iters)
    gen_rules = agent_res.get("generated_rules", [])

    generated_packets: List[Dict] = []
    packet_gen_error = ""
    if gen_rules and agent_res.get("verification_status", {}).get("syntax_valid"):
        try:
            generated_packets = generate_packets_from_rules(gen_rules, default_policy=dp, max_packets=max_packets)
        except ValueError as e:
            packet_gen_error = str(e)

    sandbox_ver: Optional[Dict] = None
    if generated_packets and not skip_netns:
        sandbox_ver = verify_policy(gen_rules, dp, generated_packets)

    return {
        "query": query,
        "default_policy": dp,
        "default_policy_reason": dp_reason,
        "agent_result": agent_res,
        "generated_packets": generated_packets,
        "packet_gen_error": packet_gen_error,
        "sandbox_verification": sandbox_ver,
    }


def print_result(result: Dict, show_iptables: bool = True) -> None:
    ar = result["agent_result"]
    print(f"\n[1] Default policy : {result['default_policy']} ({result['default_policy_reason']})")
    print("[2] Xung dot phat hien (deterministic):")
    if ar.get("conflicts"):
        for c in ar["conflicts"]:
            print(f"    - [{c['type']}] {c.get('blocking_rule_id')} -> {c.get('affected_rule_id')}: {c.get('explanation', c.get('reason', ''))}")
    else:
        print("    (Khong co)")

    print(f"[3] Tap rule cuoi cung ({ar.get('iterations', 1)} vong):")
    for r in ar.get("generated_rules", []):
        print(f"    {r}")
    if ar.get("explanation"):
        print(f"    Giai thich: {ar['explanation']}")

    if result["packet_gen_error"]:
        print(f"[4] Goi thu tu sinh: bo qua ({result['packet_gen_error']})")
    elif result["sandbox_verification"]:
        sv = result["sandbox_verification"]
        if sv.get("error"):
            print(f"[4] Kiem chung sandbox (self-check): LOI - {sv['error']}")
        else:
            print(f"[4] Kiem chung sandbox (self-check tren generated_rules): {sv['passed']}/{sv['total']} PASS")
            for d in sv.get("details", []):
                tag = "PASS" if d["ok"] else "FAIL"
                dport = f":{d['dport']}" if d.get("dport") is not None else ""
                print(f"    [{tag}] {d['src_ip']} -> {d['dst_ip']} ({d['proto']}{dport}) | exp={d['expected']} act={d['actual']}")
    elif result["generated_packets"]:
        print(f"[4] Da sinh {len(result['generated_packets'])} goi thu tu generated_rules (bo qua netns):")
        for p in result["generated_packets"]:
            dport = f":{p['dport']}" if p.get("dport") is not None else ""
            print(f"    - {p['src_ip']} -> {p['dst_ip']} ({p['proto']}{dport}) => {p['expected']}")

    if show_iptables and result["sandbox_verification"] and not result["sandbox_verification"].get("error"):
        print("\n[5] Bang iptables thuc te trong ns_fw:")
        subprocess.run(["ip", "netns", "exec", "ns_fw", "iptables", "-L", "FORWARD", "-n", "-v"])


def _print_context(existing_rules: List[str], network_context: Dict[str, str]) -> None:
    print("\n--- Ngu canh hien tai ---")
    print("network_context:", json.dumps(network_context, ensure_ascii=False) if network_context else "{}")
    print("existing_rules :")
    if existing_rules:
        for i, r in enumerate(existing_rules, 1):
            print(f"  E{i}: {r}")
    else:
        print("  (Trong)")


def main():
    ap = argparse.ArgumentParser(description="Interactive query-only CLI demo for AI Firewall Agent.")
    ap.add_argument("--query", help="Run a single query and exit (omit for interactive loop)")
    ap.add_argument("--default-policy", choices=["ACCEPT", "DROP"], default=None, help="Override LLM default_policy inference")
    ap.add_argument("--existing", type=Path, default=None, help="Optional text file with existing iptables rules (one per line)")
    ap.add_argument("--context", type=Path, default=None, help="Optional JSON file with network_context alias map")
    ap.add_argument("--empty", action="store_true", help="Start with empty existing_rules and network_context")
    ap.add_argument("--max-iters", type=int, default=3)
    ap.add_argument("--max-packets", type=int, default=8)
    ap.add_argument("--skip-netns", action="store_true", help="Skip firing packets in Linux network namespaces")
    args = ap.parse_args()

    existing_rules = [] if args.empty else load_existing_rules(args.existing)
    network_context = {} if args.empty else load_network_context(args.context)

    if args.query:
        res = run_query_pipeline(
            args.query, existing_rules, network_context,
            default_policy=args.default_policy, max_iters=args.max_iters,
            max_packets=args.max_packets, skip_netns=args.skip_netns,
        )
        print_result(res, show_iptables=not args.skip_netns)
        return

    print("=== AI FIREWALL AGENT — INTERACTIVE DEMO ===")
    print("Nhap yeu cau bang tieng Viet hoac tieng Anh. Lenh nhanh: :show | :clear | :exit")
    _print_context(existing_rules, network_context)

    while True:
        try:
            q = input("\nQuery> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nTam biet!")
            break
        if not q:
            continue
        low = q.lower()
        if low in ("exit", "quit", ":exit", ":quit"):
            print("Tam biet!")
            break
        if low == ":show":
            _print_context(existing_rules, network_context)
            continue
        if low == ":clear":
            existing_rules = []
            print("[OK] Da xoa existing_rules.")
            continue
        res = run_query_pipeline(
            q, existing_rules, network_context,
            default_policy=args.default_policy, max_iters=args.max_iters,
            max_packets=args.max_packets, skip_netns=args.skip_netns,
        )
        print_result(res, show_iptables=not args.skip_netns)


if __name__ == "__main__":
    main()
