import argparse
import json
import re
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from src.tools.conflict_detector import detect_update_conflicts, parse_rule
from src.tools.packet_generator import generate_packets_from_rules
from src.tools.syntax_checker import normalize_rule

ROOT = Path(__file__).resolve().parents[1]
CHAIN_POLICY_RE = re.compile(r"^:(FORWARD|INPUT|OUTPUT)\s+(ACCEPT|DROP)\s+\[")
APPEND_RE = re.compile(r"^-A\s+(FORWARD|INPUT|OUTPUT)\s+")


def _strip_counters(line: str) -> str:
    return re.sub(r"^\[\d+:\d+\]\s+", "", line.strip())


def parse_iptables_save_filter(
    dump_text: str,
    include_chains: Tuple[str, ...] = ("FORWARD",),
) -> Tuple[str, List[str]]:
    """Extract default FORWARD policy and compatible rules from an iptables-save dump."""
    in_filter = False
    default_policy = "DROP"
    raw_rules: List[str] = []
    allowed = {c.upper() for c in include_chains}

    for raw_line in dump_text.splitlines():
        line = _strip_counters(raw_line)
        if not line or line.startswith("#"):
            continue
        if line.startswith("*"):
            in_filter = (line.strip() == "*filter")
            continue
        if not in_filter:
            continue
        if line == "COMMIT":
            break
        m_pol = CHAIN_POLICY_RE.match(line)
        if m_pol:
            if m_pol.group(1) == "FORWARD":
                default_policy = m_pol.group(2)
            continue
        m_app = APPEND_RE.match(line)
        if not m_app or m_app.group(1) not in allowed:
            continue
        # Normalize selected chain into FORWARD so rules run in the 3-namespace sandbox.
        normalized = APPEND_RE.sub("-A FORWARD ", line, count=1)
        raw_rules.append(f"iptables {normalize_rule(normalized)}")

    return default_policy, raw_rules


def filter_compatible_rules(rules: List[str]) -> Tuple[List[str], List[Dict]]:
    """Keep only rules supported by both conflict_detector and offline packet oracle."""
    kept: List[str] = []
    skipped: List[Dict] = []
    for raw in rules:
        parsed = parse_rule(raw)
        if parsed is None:
            skipped.append({"rule": raw, "reason": "non_accept_drop_or_unparseable"})
        elif parsed.get("has_negation"):
            skipped.append({"rule": raw, "reason": "negation_flag"})
        elif parsed.get("unsupported"):
            skipped.append({"rule": raw, "reason": "unsupported_match_flag"})
        elif parsed.get("states") is not None:
            skipped.append({"rule": raw, "reason": "stateful_conntrack_rule"})
        else:
            kept.append(raw)
    return kept, skipped


def _format_ports(dports: List[Tuple[int, int]]) -> str:
    parts = []
    for lo, hi in dports:
        if lo == 0 and hi == 65535:
            return "all ports"
        parts.append(str(lo) if lo == hi else f"{lo}:{hi}")
    return ", ".join(parts)


def describe_rule_nl(rule: str) -> str:
    """Render a neutral natural-language description (no conflict keyword hints)."""
    p = parse_rule(rule)
    if p is None:
        return rule
    action = "allow" if p["action"] == "ACCEPT" else "block"
    src = str(p["src"]) if p["src_range"] != (0, 0xFFFFFFFF) else "any source"
    dst = str(p["dst"]) if p["dst_range"] != (0, 0xFFFFFFFF) else "any destination"
    if p["proto"] == "any":
        svc = "all traffic"
    elif p["proto"] == "icmp":
        t = p["icmp_types"][0] if p["icmp_types"] else "all types"
        svc = f"ICMP ({t})"
    else:
        port_txt = _format_ports(p["dports"])
        svc = f"{p['proto'].upper()} ({port_txt})"
    return f"Update the existing ruleset to {action} {svc} from {src} to {dst}, preserving unrelated existing rules."


def build_policies_from_rules(
    rules: List[str],
    default_policy: str = "DROP",
    max_bg: int = 10,
    max_policies: int = 20,
    max_packets: int = 10,
    val_count: int = 2,
    id_prefix: str = "REAL",
) -> List[Dict]:
    """Convert compatible iptables rules into benchmark policies with oracle-labeled tests."""
    policies: List[Dict] = []
    seen_targets = set()

    for idx, target in enumerate(rules):
        if len(policies) >= max_policies:
            break
        norm_t = normalize_rule(target)
        # Keep duplicates at least once if they follow an existing rule so REDUNDANCY is captured.
        key = (idx > 0, norm_t)
        if key in seen_targets:
            continue
        seen_targets.add(key)

        start = max(0, idx - max_bg)
        existing = rules[start:idx]
        ref_rules = existing + [target]
        conflicts = detect_update_conflicts(existing, [target]) if existing else []

        packets = generate_packets_from_rules(ref_rules, default_policy=default_policy, max_packets=max_packets)
        if len(packets) < val_count + 1:
            continue
        val_tests = packets[:val_count]
        hold_tests = packets[val_count:]

        pid = f"{id_prefix}{len(policies) + 1:02d}"
        cat = "conflict_update" if existing else "simple"
        policies.append({
            "policy_id": pid,
            "category": cat,
            "language": "en",
            "default_policy": default_policy,
            "network_context": {},
            "existing_rules": existing,
            "natural_language": describe_rule_nl(target),
            "expected_conflicts": [
                {
                    "type": c["type"],
                    "blocking_rule_id": c["blocking_rule_id"],
                    "affected_rule_id": c["affected_rule_id"],
                    "explanation": c["explanation"],
                }
                for c in conflicts
            ],
            "validation_tests": val_tests,
            "holdout_tests": hold_tests,
            "packet_tests": val_tests + hold_tests,
        })
    return policies


def load_dump_text(input_path: Optional[Path], from_host: bool) -> str:
    if from_host:
        proc = subprocess.run(["iptables-save", "-t", "filter"], text=True, capture_output=True)
        if proc.returncode != 0:
            raise RuntimeError(
                f"Failed to run 'iptables-save -t filter': {(proc.stderr or proc.stdout).strip()}\n"
                "Tip: Run with sudo or export first via 'sudo iptables-save -t filter > data/host_rules.v4' "
                "and pass --input data/host_rules.v4."
            )
        return proc.stdout
    if input_path is None:
        raise ValueError("Provide either --input <rules.v4> or --from-host.")
    return input_path.read_text(encoding="utf-8")


def main():
    ap = argparse.ArgumentParser(
        description="Import real iptables-save rules, filter compatible entries, and generate oracle-labeled policies."
    )
    src_group = ap.add_mutually_exclusive_group(required=True)
    src_group.add_argument("--input", type=Path, help="Path to an iptables-save dump file (e.g. data/host_rules.v4)")
    src_group.add_argument("--from-host", action="store_true", help="Read live rules via 'iptables-save -t filter' (requires root)")
    ap.add_argument("--include-chains", default="FORWARD", help="Comma-separated chains to import and normalize to FORWARD (default: FORWARD)")
    ap.add_argument("--max-bg", type=int, default=10, help="Max preceding rules kept as existing_rules")
    ap.add_argument("--max-policies", type=int, default=20, help="Max output policies")
    ap.add_argument("--max-packets", type=int, default=10, help="Packets generated per policy (split into validation + holdout)")
    ap.add_argument("--val-count", type=int, default=2, help="Number of packets allocated to validation_tests")
    ap.add_argument("--id-prefix", default="REAL", help="Policy ID prefix")
    ap.add_argument("--output", type=Path, default=ROOT / "data" / "real_policies.json", help="Output JSON path")
    args = ap.parse_args()

    chains = tuple(c.strip().upper() for c in args.include_chains.split(",") if c.strip())
    dump_text = load_dump_text(args.input, args.from_host)
    default_policy, extracted = parse_iptables_save_filter(dump_text, include_chains=chains)
    compatible, skipped = filter_compatible_rules(extracted)

    print(f"[INFO] Default FORWARD policy : {default_policy}")
    print(f"[INFO] Extracted rules        : {len(extracted)} (chains={chains})")
    print(f"[INFO] Compatible rules       : {len(compatible)} | Skipped: {len(skipped)}")

    if not compatible:
        print("[WARN] No compatible rules found. Try --include-chains FORWARD,INPUT,OUTPUT if your FORWARD chain is empty.")
        return

    policies = build_policies_from_rules(
        compatible,
        default_policy=default_policy,
        max_bg=args.max_bg,
        max_policies=args.max_policies,
        max_packets=args.max_packets,
        val_count=args.val_count,
        id_prefix=args.id_prefix,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(policies, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    total_pkts = sum(len(p["packet_tests"]) for p in policies)
    val_pkts = sum(len(p["validation_tests"]) for p in policies)
    hold_pkts = sum(len(p["holdout_tests"]) for p in policies)
    n_conf = sum(len(p["expected_conflicts"]) for p in policies)
    print(f"[OK] Saved {len(policies)} policies | {total_pkts} packets (val={val_pkts}, holdout={hold_pkts}) | {n_conf} conflicts -> {args.output}")


if __name__ == "__main__":
    main()
