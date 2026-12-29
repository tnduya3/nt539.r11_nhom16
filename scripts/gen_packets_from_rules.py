import argparse
import json
from pathlib import Path
from typing import List

from src.tools.packet_generator import generate_packets_from_rules


def main():
    ap = argparse.ArgumentParser(
        description="Generate edge-case packet_tests labeled strictly by ground-truth iptables rules."
    )
    ap.add_argument("--default-policy", choices=["ACCEPT", "DROP"], default="DROP")
    ap.add_argument("--rule", action="append", default=[], help="iptables -A FORWARD rule (repeatable)")
    ap.add_argument("--rules-file", type=Path, help="Optional text file with one iptables rule per line")
    ap.add_argument("--max-packets", type=int, default=12)
    ap.add_argument("--output", type=Path, help="Optional JSON output path")
    args = ap.parse_args()

    rules: List[str] = list(args.rule)
    if args.rules_file:
        for line in args.rules_file.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if s and not s.startswith("#"):
                rules.append(s)

    if not rules:
        ap.error("Provide at least one --rule or --rules-file.")

    packets = generate_packets_from_rules(rules, default_policy=args.default_policy, max_packets=args.max_packets)
    out_json = json.dumps(packets, ensure_ascii=False, indent=2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(out_json + "\n", encoding="utf-8")
        print(f"[OK] Generated {len(packets)} oracle-labeled packets -> {args.output}")
    else:
        print(out_json)


if __name__ == "__main__":
    main()
