import ipaddress
import shlex
from typing import Dict, List, Optional, Tuple

from src.tools.syntax_checker import normalize_rule

ICMP_TYPE_ALIASES = {
    "0": "echo-reply",
    "echo-reply": "echo-reply",
    "3": "destination-unreachable",
    "destination-unreachable": "destination-unreachable",
    "8": "echo-request",
    "echo-request": "echo-request",
    "11": "time-exceeded",
    "time-exceeded": "time-exceeded",
}

UNSUPPORTED_MATCH_FLAGS = {
    "-i", "--in-interface",
    "-o", "--out-interface",
    "--tcp-flags", "--syn",
    "--limit", "--limit-burst",
    "--mac-source",
    "--mark",
    "--comment",
    "--string", "--hex-string",
    "--uid-owner", "--gid-owner",
}


def _ports(s: str) -> List[Tuple[int, int]]:
    out: List[Tuple[int, int]] = []
    for p in s.split(","):
        p = p.strip()
        if not p:
            continue
        if ":" in p:
            a, b = p.split(":", 1)
            lo = int(a) if a else 0
            hi = int(b) if b else 65535
            out.append((lo, hi))
        else:
            v = int(p)
            out.append((v, v))
    return _merge_ranges(out)


def _merge_ranges(ranges: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    if not ranges:
        return []
    ordered = sorted(ranges, key=lambda x: (x[0], x[1]))
    merged = [ordered[0]]
    for lo, hi in ordered[1:]:
        prev_lo, prev_hi = merged[-1]
        if lo <= prev_hi + 1:
            merged[-1] = (prev_lo, max(prev_hi, hi))
        else:
            merged.append((lo, hi))
    return merged


def _ranges_cover(outer: List[Tuple[int, int]], inner: List[Tuple[int, int]]) -> bool:
    merged_outer = _merge_ranges(outer)
    merged_inner = _merge_ranges(inner)
    return all(any(lo1 <= lo2 and hi2 <= hi1 for lo1, hi1 in merged_outer) for lo2, hi2 in merged_inner)


def _parse_ip_range(s: str) -> Tuple[int, int]:
    if "-" in s:
        a, b = s.split("-", 1)
        return (int(ipaddress.ip_address(a.strip())), int(ipaddress.ip_address(b.strip())))
    addr = int(ipaddress.ip_address(s.strip()))
    return (addr, addr)


def _net_to_range(net: ipaddress.IPv4Network) -> Tuple[int, int]:
    return (int(net.network_address), int(net.broadcast_address))


def _range_covers(outer: Tuple[int, int], inner: Tuple[int, int]) -> bool:
    return outer[0] <= inner[0] and inner[1] <= outer[1]


def _normalize_icmp_type(val: str) -> str:
    low = val.strip().lower()
    return ICMP_TYPE_ALIASES.get(low, low)


def parse_rule(rule: str) -> Optional[Dict]:
    try:
        toks = shlex.split(rule.strip())
    except ValueError:
        return None
    if toks and toks[0] == "sudo":
        toks = toks[1:]
    if toks and toks[0] == "iptables":
        toks = toks[1:]
    if not toks:
        return None

    src = ipaddress.ip_network("0.0.0.0/0")
    dst = ipaddress.ip_network("0.0.0.0/0")
    src_range = _net_to_range(src)
    dst_range = _net_to_range(dst)
    proto = "any"
    dports: List[Tuple[int, int]] = [(0, 65535)]
    sports: List[Tuple[int, int]] = [(0, 65535)]
    icmp_types: Optional[List[str]] = None
    states: Optional[List[str]] = None
    act: Optional[str] = None
    has_negation = False
    unsupported = False
    negated = False

    i = 0
    while i < len(toks):
        t = toks[i]
        if t == "!":
            negated = True
            has_negation = True
            i += 1
            continue
        if t in ("-s", "--source") and i + 1 < len(toks):
            if not negated:
                src = ipaddress.ip_network(toks[i + 1], strict=False)
                src_range = _net_to_range(src)
            negated = False
            i += 2
        elif t in ("-d", "--destination") and i + 1 < len(toks):
            if not negated:
                dst = ipaddress.ip_network(toks[i + 1], strict=False)
                dst_range = _net_to_range(dst)
            negated = False
            i += 2
        elif t == "--src-range" and i + 1 < len(toks):
            if not negated:
                src_range = _parse_ip_range(toks[i + 1])
            negated = False
            i += 2
        elif t == "--dst-range" and i + 1 < len(toks):
            if not negated:
                dst_range = _parse_ip_range(toks[i + 1])
            negated = False
            i += 2
        elif t in ("--sport", "--source-port", "--sports", "--source-ports") and i + 1 < len(toks):
            if not negated:
                sports = _ports(toks[i + 1])
            negated = False
            i += 2
        elif t in ("-p", "--protocol") and i + 1 < len(toks):
            if not negated:
                p = toks[i + 1].lower()
                proto = "any" if p == "all" else p
            negated = False
            i += 2
        elif t in ("--dport", "--destination-port", "--dports", "--destination-ports") and i + 1 < len(toks):
            if not negated:
                dports = _ports(toks[i + 1])
            negated = False
            i += 2
        elif t == "--icmp-type" and i + 1 < len(toks):
            if not negated:
                icmp_types = [_normalize_icmp_type(toks[i + 1])]
            negated = False
            i += 2
        elif t in ("--ctstate", "--state") and i + 1 < len(toks):
            if not negated:
                states = sorted(s.strip().upper() for s in toks[i + 1].split(",") if s.strip())
            negated = False
            i += 2
        elif t == "-m" and i + 1 < len(toks):
            mod = toks[i + 1].lower()
            if mod not in ("tcp", "udp", "icmp", "multiport", "conntrack", "state", "iprange"):
                unsupported = True
            negated = False
            i += 2
        elif t in ("-j", "--jump") and i + 1 < len(toks):
            a = toks[i + 1].upper()
            act = "DROP" if a in ("DROP", "REJECT") else a
            negated = False
            i += 2
        elif t in UNSUPPORTED_MATCH_FLAGS:
            unsupported = True
            negated = False
            i += 2 if t not in ("--syn",) else 1
        else:
            negated = False
            i += 1

    if act not in ("ACCEPT", "DROP"):
        return None
    return {
        "raw": rule,
        "src": src,
        "dst": dst,
        "src_range": src_range,
        "dst_range": dst_range,
        "proto": proto,
        "dports": dports,
        "sports": sports,
        "icmp_types": icmp_types,
        "states": states,
        "action": act,
        "has_negation": has_negation,
        "unsupported": unsupported,
    }


def rule_covers(r1: Dict, r2: Dict) -> bool:
    """Return True iff r1 strictly covers (is a superset of) r2's match space."""
    if r1.get("has_negation") or r2.get("has_negation"):
        return False
    if r1.get("unsupported") or r2.get("unsupported"):
        return False
    if not (_range_covers(r1["src_range"], r2["src_range"]) and _range_covers(r1["dst_range"], r2["dst_range"])):
        return False
    if r1["states"] is not None:
        if r2["states"] is None or not set(r2["states"]).issubset(r1["states"]):
            return False
    if r1["proto"] == "any":
        return True
    if r1["proto"] != r2["proto"]:
        return False
    if r1["proto"] in ("tcp", "udp"):
        if not _ranges_cover(r1["sports"], r2["sports"]):
            return False
        if not _ranges_cover(r1["dports"], r2["dports"]):
            return False
    if r1["proto"] == "icmp" and r1["icmp_types"] is not None and r1["icmp_types"] != r2["icmp_types"]:
        return False
    return True


def _ranges_overlap(a: List[Tuple[int, int]], b: List[Tuple[int, int]]) -> bool:
    ma, mb = _merge_ranges(a), _merge_ranges(b)
    return any(max(lo1, lo2) <= min(hi1, hi2) for lo1, hi1 in ma for lo2, hi2 in mb)


def _range_overlaps(a: Tuple[int, int], b: Tuple[int, int]) -> bool:
    return max(a[0], b[0]) <= min(a[1], b[1])


def rules_overlap(r1: Dict, r2: Dict) -> bool:
    """Return True iff r1 and r2 share at least one potentially matching packet."""
    if r1.get("has_negation") or r2.get("has_negation"):
        return False
    if r1.get("unsupported") or r2.get("unsupported"):
        return False
    if not (_range_overlaps(r1["src_range"], r2["src_range"]) and _range_overlaps(r1["dst_range"], r2["dst_range"])):
        return False
    if r1["states"] is not None and r2["states"] is not None:
        if not (set(r1["states"]) & set(r2["states"])):
            return False
    if r1["proto"] != "any" and r2["proto"] != "any" and r1["proto"] != r2["proto"]:
        return False
    if r1["proto"] in ("tcp", "udp") and r2["proto"] in ("tcp", "udp"):
        if not _ranges_overlap(r1["sports"], r2["sports"]):
            return False
        if not _ranges_overlap(r1["dports"], r2["dports"]):
            return False
    if r1["proto"] == "icmp" and r2["proto"] == "icmp":
        if r1["icmp_types"] is not None and r2["icmp_types"] is not None:
            if not (set(r1["icmp_types"]) & set(r2["icmp_types"])):
                return False
    return True


def detect_internal_conflicts(rules: List[str], include_partial: bool = False) -> List[Dict]:
    ps = [parse_rule(r) for r in rules]
    res: List[Dict] = []
    for j, rj in enumerate(ps):
        if not rj:
            continue
        for i in range(j):
            ri = ps[i]
            if not ri:
                continue
            if rule_covers(ri, rj):
                ct = "REDUNDANCY" if ri["action"] == rj["action"] else "SHADOWING"
                msg = f"Rule #{i+1} ({ri['action']}) bao phu toan bo Rule #{j+1} ({rj['action']})."
                res.append({
                    "type": ct,
                    "scope": "FULL",
                    "blocking_rule_id": str(i + 1),
                    "affected_rule_id": str(j + 1),
                    "rule_a": rules[i],
                    "rule_b": rules[j],
                    "explanation": msg,
                    "reason": msg,
                })
                break
            elif include_partial and ri["action"] != rj["action"] and rules_overlap(ri, rj):
                msg = f"Rule #{i+1} ({ri['action']}) giao nhau mot phan (partial shadowing) voi Rule #{j+1} ({rj['action']})."
                res.append({
                    "type": "SHADOWING",
                    "scope": "PARTIAL",
                    "blocking_rule_id": str(i + 1),
                    "affected_rule_id": str(j + 1),
                    "rule_a": rules[i],
                    "rule_b": rules[j],
                    "explanation": msg,
                    "reason": msg,
                })
    return res


def detect_update_conflicts(existing_rules: List[str], new_rules: List[str], include_partial: bool = False) -> List[Dict]:
    po = [parse_rule(r) for r in existing_rules]
    pn = [parse_rule(r) for r in new_rules]
    res: List[Dict] = []
    for j, rj in enumerate(pn):
        if not rj:
            continue
        for i, ri in enumerate(po):
            if not ri:
                continue
            if rule_covers(ri, rj):
                ct = "REDUNDANCY" if ri["action"] == rj["action"] else "SHADOWING"
                msg = f"Rule cu E{i+1} ({ri['action']}) bao phu toan bo rule moi N{j+1} ({rj['action']})."
                res.append({
                    "type": ct,
                    "scope": "FULL",
                    "blocking_rule_id": f"E{i+1}",
                    "affected_rule_id": f"N{j+1}",
                    "existing_rule": existing_rules[i],
                    "new_rule": new_rules[j],
                    "explanation": msg,
                    "reason": msg,
                })
                break
            elif include_partial and ri["action"] != rj["action"] and rules_overlap(ri, rj):
                msg = f"Rule cu E{i+1} ({ri['action']}) giao nhau mot phan (partial shadowing) voi rule moi N{j+1} ({rj['action']})."
                res.append({
                    "type": "SHADOWING",
                    "scope": "PARTIAL",
                    "blocking_rule_id": f"E{i+1}",
                    "affected_rule_id": f"N{j+1}",
                    "existing_rule": existing_rules[i],
                    "new_rule": new_rules[j],
                    "explanation": msg,
                    "reason": msg,
                })
    return res


def extract_candidate_new_rules(existing_rules: List[str], generated_rules: List[str]) -> List[str]:
    """Deterministically isolate rules in generated_rules not already in existing_rules."""
    existing_norm = {normalize_rule(r) for r in existing_rules}
    return [r for r in generated_rules if normalize_rule(r) not in existing_norm]


def detect_conflicts_deterministic(
    existing_rules: List[str],
    generated_rules: List[str],
    include_partial: bool = False,
) -> List[Dict]:
    """Detect conflicts without trusting LLM-labeled new_rules.

    When existing_rules is non-empty, compares every rule in generated_rules that is not
    identical to an existing rule against existing_rules (for shadowing/redundancy against
    the baseline ruleset), and also checks internal conflicts inside generated_rules.
    """
    if existing_rules:
        new_candidates = extract_candidate_new_rules(existing_rules, generated_rules)
        if new_candidates:
            return detect_update_conflicts(existing_rules, new_candidates, include_partial=include_partial)
        # No novel rule added (e.g. LLM correctly dropped a duplicate/redundant rule,
        # or kept only existing rules) -> check internal conflicts only.
    return detect_internal_conflicts(generated_rules, include_partial=include_partial)
