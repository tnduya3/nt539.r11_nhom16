import ipaddress
from typing import Dict, List, Optional, Tuple

from src.tools.conflict_detector import parse_rule

DEFAULT_ALT_PROTO = {"tcp": "udp", "udp": "tcp", "icmp": "tcp"}


def _ip_str(val: int) -> str:
    return str(ipaddress.ip_address(val))


def _range_sample_ips(ip_range: Tuple[int, int]) -> List[int]:
    """Return representative boundary IPs (routable for 0.0.0.0/0, else CIDR edges)."""
    lo, hi = ip_range
    if lo == 0 and hi == 0xFFFFFFFF:
        return [
            int(ipaddress.ip_address("10.0.1.10")),
            int(ipaddress.ip_address("192.168.1.20")),
        ]
    samples: List[int] = []
    if lo == hi:
        samples.append(lo)
    elif hi - lo <= 2:
        samples.extend([lo, hi])
    else:
        # Prefer usable host addresses inside CIDR (network+1, broadcast-1) plus midpoint.
        samples.extend([lo + 1, hi - 1, (lo + hi) // 2])
    return samples


def _range_outside_ips(ip_range: Tuple[int, int]) -> List[int]:
    lo, hi = ip_range
    out: List[int] = []
    if hi < 0xFFFFFFFF:
        out.append(hi + 1)
    if lo > 0:
        out.append(lo - 1)
    return out


def _pick_ports_inside(dports: List[Tuple[int, int]]) -> List[int]:
    pts: List[int] = []
    for lo, hi in dports:
        if lo == 0 and hi == 65535:
            pts.extend([80, 443])
        elif lo == hi:
            pts.append(lo)
        else:
            pts.append(lo)
            pts.append(hi)
            if hi - lo >= 2:
                pts.append((lo + hi) // 2)
    return list(dict.fromkeys(pts))


def _pick_ports_outside(dports: List[Tuple[int, int]]) -> List[int]:
    out: List[int] = []
    for lo, hi in dports:
        if lo == 0 and hi == 65535:
            continue
        if lo > 1:
            out.append(lo - 1)
        if hi < 65535:
            out.append(hi + 1)
    return list(dict.fromkeys(out))


def eval_packet_first_match(rules: List[str], default_policy: str, packet: Dict) -> str:
    """Evaluate a packet against iptables rules using first-match semantics.

    Returns "ALLOW" or "DENY". Raises ValueError for rules with unsupported
    negation/interface flags so callers never silently trust an imprecise label.
    """
    src_int = int(ipaddress.ip_address(packet["src_ip"]))
    dst_int = int(ipaddress.ip_address(packet["dst_ip"]))
    proto = packet["proto"].lower()
    dport = int(packet["dport"]) if packet.get("dport") is not None else None
    sport = int(packet.get("sport", 44444))
    icmp_type = str(packet.get("icmp_type", "echo-request")).lower()

    for raw in rules:
        r = parse_rule(raw)
        if r is None:
            continue
        if r.get("has_negation") or r.get("unsupported"):
            raise ValueError(f"Unsupported rule features for offline oracle: {raw}")
        if r["states"] is not None:
            raise ValueError(f"Stateful rule requires live conntrack oracle: {raw}")
        if not (r["src_range"][0] <= src_int <= r["src_range"][1]):
            continue
        if not (r["dst_range"][0] <= dst_int <= r["dst_range"][1]):
            continue
        if r["proto"] != "any" and r["proto"] != proto:
            continue
        if r["proto"] in ("tcp", "udp"):
            if dport is None or not any(lo <= dport <= hi for lo, hi in r["dports"]):
                continue
            if not any(lo <= sport <= hi for lo, hi in r["sports"]):
                continue
        if r["proto"] == "icmp" and r["icmp_types"] is not None:
            if icmp_type not in r["icmp_types"]:
                continue
        return "ALLOW" if r["action"] == "ACCEPT" else "DENY"

    return "ALLOW" if str(default_policy).upper() == "ACCEPT" else "DENY"


def _pkt_key(p: Dict) -> Tuple:
    return (p["src_ip"], p["dst_ip"], p["proto"].lower(), p.get("dport"))


def _make_pkt(src: str, dst: str, proto: str, dport: Optional[int], rules: List[str], dp: str) -> Dict:
    p = {"src_ip": src, "dst_ip": dst, "proto": proto, "dport": None if proto == "icmp" else dport}
    p["expected"] = eval_packet_first_match(rules, dp, p)
    return p


def generate_packets_from_rules(
    rules: List[str],
    default_policy: str = "DROP",
    max_packets: int = 12,
    seed_packets: Optional[List[Dict]] = None,
) -> List[Dict]:
    """Generate edge-case packets directly from ground-truth iptables rules.

    Labels are computed strictly by first-match evaluation against `rules`
    and `default_policy`, guaranteeing zero label mismatch.
    """
    parsed = [r for r in (parse_rule(raw) for raw in rules) if r is not None]
    if not parsed:
        return []

    in_candidates: List[Dict] = []
    edge_candidates: List[Dict] = []
    seen = set()

    def _add(bucket: List[Dict], pkt: Dict) -> None:
        k = _pkt_key(pkt)
        if k not in seen:
            seen.add(k)
            bucket.append(pkt)

    # 1. Include any caller-supplied seeds, re-labeled strictly by the ground-truth oracle.
    for s in seed_packets or []:
        _add(in_candidates, _make_pkt(s["src_ip"], s["dst_ip"], s["proto"].lower(), s.get("dport"), rules, default_policy))

    # 2. Generate boundary & negative packets for every rule (most-specific rules first naturally hit first).
    for r in parsed:
        src_in = _range_sample_ips(r["src_range"])
        dst_in = _range_sample_ips(r["dst_range"])
        src_out = _range_outside_ips(r["src_range"])
        dst_out = _range_outside_ips(r["dst_range"])

        proto = "tcp" if r["proto"] == "any" else r["proto"]
        ports_in = [None] if proto == "icmp" else _pick_ports_inside(r["dports"])
        ports_out = [] if proto == "icmp" else _pick_ports_outside(r["dports"])
        alt_proto = DEFAULT_ALT_PROTO.get(proto, "tcp")

        # Inside hits (first/last/mid IP & port)
        for s_ip in src_in[:2]:
            for d_ip in dst_in[:1]:
                for dp_val in ports_in[:2]:
                    _add(in_candidates, _make_pkt(_ip_str(s_ip), _ip_str(d_ip), proto, dp_val, rules, default_policy))

        # Outside CIDR edges
        if src_out and dst_in:
            _add(edge_candidates, _make_pkt(_ip_str(src_out[0]), _ip_str(dst_in[0]), proto, ports_in[0], rules, default_policy))
        if dst_out and src_in:
            _add(edge_candidates, _make_pkt(_ip_str(src_in[0]), _ip_str(dst_out[0]), proto, ports_in[0], rules, default_policy))

        # Outside port edges (port - 1, port + 1)
        if src_in and dst_in:
            for p_out in ports_out[:2]:
                _add(edge_candidates, _make_pkt(_ip_str(src_in[0]), _ip_str(dst_in[0]), proto, p_out, rules, default_policy))
            # Wrong protocol
            alt_port = 53 if alt_proto == "udp" else (80 if alt_proto == "tcp" else None)
            _add(edge_candidates, _make_pkt(_ip_str(src_in[0]), _ip_str(dst_in[0]), alt_proto, ports_in[0] if alt_proto != "icmp" and ports_in[0] is not None else alt_port, rules, default_policy))
            # Reverse direction (dst -> src)
            _add(edge_candidates, _make_pkt(_ip_str(dst_in[0]), _ip_str(src_in[0]), proto, ports_in[0], rules, default_policy))

    # 3. Interleave inside hits and boundary/negative edge cases up to max_packets.
    selected: List[Dict] = []
    i = j = 0
    while len(selected) < max_packets and (i < len(in_candidates) or j < len(edge_candidates)):
        if i < len(in_candidates):
            selected.append(in_candidates[i])
            i += 1
        if len(selected) < max_packets and j < len(edge_candidates):
            selected.append(edge_candidates[j])
            j += 1
    return selected
