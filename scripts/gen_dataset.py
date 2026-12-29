import ipaddress
import json
from pathlib import Path
from typing import Dict, List, Tuple

ROOT = Path(__file__).resolve().parents[1]


def pkt(s: str, d: str, p: str, dp, exp: str) -> Dict:
    return {"src_ip": s, "dst_ip": d, "proto": p, "dport": dp, "expected": exp}


def _cidr_edges(cidr: str) -> Tuple[str, str, str]:
    """Return (first_ip, last_ip, outside_neighbor_ip) for an IPv4 CIDR."""
    net = ipaddress.ip_network(cidr, strict=False)
    first = str(net.network_address + 1) if net.prefixlen <= 30 else str(net.network_address)
    last = str(net.broadcast_address - 1) if net.prefixlen <= 30 else str(net.broadcast_address)
    after = int(net.broadcast_address) + 1
    outside = str(ipaddress.ip_address(after if after <= 0xFFFFFFFF else int(net.network_address) - 1))
    return first, last, outside


def _split_tests(tests: List[Dict]) -> Tuple[List[Dict], List[Dict]]:
    """Strictly disjoint split: 2 validation tests, remaining 6-8 holdout tests."""
    # Deduplicate while preserving order
    seen = set()
    uniq = []
    for t in tests:
        key = json.dumps(t, sort_keys=True)
        if key not in seen:
            seen.add(key)
            uniq.append(t)
    val = uniq[:2]
    hold = uniq[2:]
    return val, hold


def _mk_policy(
    pid: str,
    cat: str,
    dp: str,
    nl: str,
    tests: List[Dict],
    lang: str,
    existing: List[str] = None,
    conf: List[Dict] = None,
    network_context: Dict[str, str] = None,
) -> Dict:
    val, hold = _split_tests(tests)
    return {
        "policy_id": pid,
        "category": cat,
        "language": lang,
        "default_policy": dp,
        "network_context": network_context or {},
        "existing_rules": existing or [],
        "natural_language": nl,
        "expected_conflicts": conf or [],
        "validation_tests": val,
        "holdout_tests": hold,
        "packet_tests": val + hold,
    }


def _single_tests(src_cidr: str, dst_ip: str, proto: str, port, dp: str) -> List[Dict]:
    """Generate 8 edge-case packet tests for a single-rule policy."""
    allow_act = "ALLOW" if dp == "DROP" else "DENY"
    other_act = "DENY" if dp == "DROP" else "ALLOW"
    f_ip, l_ip, out_ip = _cidr_edges(src_cidr)
    mid_ip = str(ipaddress.ip_network(src_cidr, strict=False).network_address + (2 if "/" in src_cidr and not src_cidr.endswith("/32") else 0))
    if proto == "icmp":
        base = [
            pkt(f_ip, dst_ip, "icmp", None, allow_act),
            pkt(l_ip, dst_ip, "icmp", None, allow_act),
            pkt(out_ip, dst_ip, "icmp", None, other_act),
            pkt(f_ip, dst_ip, "tcp", 80, other_act),
            pkt(f_ip, dst_ip, "udp", 53, other_act),
            pkt(dst_ip, f_ip, "icmp", None, other_act),  # reverse direction
            pkt(mid_ip, dst_ip, "icmp", None, allow_act),
            pkt(f_ip, "192.0.2.254", "icmp", None, other_act),
            pkt(str(ipaddress.ip_address(int(ipaddress.ip_network(src_cidr, strict=False).network_address) - 1)), dst_ip, "icmp", None, other_act),
            pkt(f_ip, dst_ip, "tcp", 443, other_act),
            pkt(f_ip, "192.0.2.253", "icmp", None, other_act),
        ]
        # Keep unique entries up to 8
        seen, out = set(), []
        for t in base:
            k = json.dumps(t, sort_keys=True)
            if k not in seen:
                seen.add(k)
                out.append(t)
        return out[:8]
    alt_proto = "udp" if proto == "tcp" else "tcp"
    p_lo = port - 1 if port > 1 else port + 2
    p_hi = port + 1 if port < 65535 else port - 2
    return _dedup_eight([
        pkt(f_ip, dst_ip, proto, port, allow_act),
        pkt(l_ip, dst_ip, proto, port, allow_act),
        pkt(out_ip, dst_ip, proto, port, other_act),
        pkt(f_ip, dst_ip, proto, p_lo, other_act),
        pkt(f_ip, dst_ip, proto, p_hi, other_act),
        pkt(f_ip, dst_ip, alt_proto, port, other_act),
        pkt(dst_ip, f_ip, proto, port, other_act),  # reverse direction
        pkt(f_ip, "192.0.2.254", proto, port, other_act),
        pkt(str(ipaddress.ip_address(int(ipaddress.ip_network(src_cidr, strict=False).network_address) - 1)), dst_ip, proto, port, other_act),
        pkt(f_ip, "192.0.2.253", proto, port, other_act),
    ])


def _dedup_eight(base: List[Dict]) -> List[Dict]:
    seen, out = set(), []
    for t in base:
        k = json.dumps(t, sort_keys=True)
        if k not in seen:
            seen.add(k)
            out.append(t)
    return out[:8]


def build_policies() -> List[Dict]:
    policies: List[Dict] = []

    # -------------------------------------------------------------------------
    # 1. SIMPLE (25 policies: P01-P25) — mixed VI accented, VI unaccented, EN
    # -------------------------------------------------------------------------
    simple_specs = [
        ("P01", "DROP", "vi", "10.0.1.0/24", "192.168.10.10", "tcp", 80,
         "Cho phép mạng 10.0.1.0/24 truy cập HTTP (TCP 80) đến máy chủ 192.168.10.10. Chặn các lưu lượng còn lại."),
        ("P02", "DROP", "vi_ascii", "10.0.2.0/24", "192.168.10.20", "tcp", 22,
         "Chi cho phep mang 10.0.2.0/24 ket noi SSH (TCP 22) toi 192.168.10.20."),
        ("P03", "DROP", "en", "10.10.0.0/16", "192.168.53.53", "udp", 53,
         "Allow subnet 10.10.0.0/16 to send DNS queries (UDP 53) to 192.168.53.53 and drop all other traffic."),
        ("P04", "DROP", "vi", "10.0.5.0/24", "192.168.1.100", "icmp", None,
         "Cho phép mạng 10.0.5.0/24 gửi gói ping (ICMP) đến 192.168.1.100."),
        ("P05", "ACCEPT", "vi", "10.0.99.0/24", "192.168.20.5", "tcp", 3306,
         "Mặc định cho phép, nhưng chặn mạng 10.0.99.0/24 truy cập MySQL (TCP 3306) đến 192.168.20.5."),
        ("P06", "DROP", "en", "10.20.0.0/22", "192.168.100.10", "tcp", 443,
         "Permit HTTPS traffic (TCP 443) from 10.20.0.0/22 to the web gateway at 192.168.100.10."),
        ("P07", "ACCEPT", "en", "10.30.0.0/21", "192.168.50.12", "tcp", 23,
         "Default allow policy. Block Telnet (TCP 23) from 10.30.0.0/21 to 192.168.50.12."),
        ("P08", "DROP", "vi", "10.20.1.0/24", "192.168.30.15", "tcp", 5432,
         "Cho phép dải mạng 10.20.1.0/24 kết nối cơ sở dữ liệu PostgreSQL (TCP 5432) tới 192.168.30.15."),
        ("P09", "DROP", "vi_ascii", "10.30.0.0/24", "192.168.40.10", "udp", 514,
         "Cho phep mang 10.30.0.0/24 gui Syslog (UDP 514) den 192.168.40.10."),
        ("P10", "ACCEPT", "vi", "10.50.50.50/32", "192.168.12.34", "icmp", None,
         "Mặc định cho phép, riêng máy 10.50.50.50 bị chặn ping (ICMP) đến 192.168.12.34."),
        ("P11", "DROP", "en", "10.60.4.0/22", "192.168.60.10", "tcp", 6379,
         "Allow Redis access on TCP 6379 from 10.60.4.0/22 to 192.168.60.10; deny everything else."),
        ("P12", "ACCEPT", "vi", "10.70.8.0/23", "192.168.70.20", "tcp", 445,
         "Mặc định chấp nhận lưu lượng, chặn SMB (TCP 445) từ 10.70.8.0/23 tới 192.168.70.20."),
        ("P13", "DROP", "vi_ascii", "10.80.1.10/32", "192.168.80.10", "tcp", 3389,
         "Chi cho phep may quan tri 10.80.1.10 ket noi RDP (TCP 3389) den 192.168.80.10."),
        ("P14", "DROP", "en", "10.90.0.0/24", "192.168.90.5", "udp", 123,
         "Only allow NTP synchronization (UDP 123) from 10.90.0.0/24 to 192.168.90.5."),
        ("P15", "ACCEPT", "en", "10.100.2.0/24", "192.168.100.25", "udp", 161,
         "Default accept. Drop SNMP queries (UDP 161) originating from 10.100.2.0/24 targeting 192.168.100.25."),
        ("P16", "DROP", "vi", "10.110.0.0/24", "192.168.110.10", "tcp", 8443,
         "Chỉ cho phép 10.110.0.0/24 truy cập cổng quản trị HTTPS (TCP 8443) trên 192.168.110.10."),
        ("P17", "ACCEPT", "vi_ascii", "10.120.0.0/22", "192.168.120.30", "tcp", 21,
         "Mac dinh cho phep. Chan ket noi FTP (TCP 21) tu dai 10.120.0.0/22 den 192.168.120.30."),
        ("P18", "DROP", "en", "10.130.16.0/21", "192.168.130.15", "tcp", 9200,
         "Grant 10.130.16.0/21 access to Elasticsearch (TCP 9200) on 192.168.130.15."),
        ("P19", "DROP", "vi", "10.140.0.0/24", "192.168.140.8", "tcp", 25,
         "Cho phép mạng 10.140.0.0/24 gửi thư SMTP (TCP 25) tới máy chủ mail 192.168.140.8."),
        ("P20", "ACCEPT", "en", "10.150.5.0/24", "192.168.150.20", "tcp", 1433,
         "Keep traffic allowed by default, except block MS SQL (TCP 1433) from 10.150.5.0/24 to 192.168.150.20."),
        ("P21", "DROP", "vi", "10.160.1.0/24", "192.168.160.5", "tcp", 8080,
         "Cho phép nhân viên thuộc 10.160.1.0/24 truy cập ứng dụng nội bộ (TCP 8080) tại 192.168.160.5."),
        ("P22", "ACCEPT", "vi_ascii", "10.170.0.0/23", "192.168.170.50", "icmp", None,
         "Mac dinh cho phep. Chan ping (ICMP) tu mang 10.170.0.0/23 den 192.168.170.50."),
        ("P23", "DROP", "en", "10.180.2.0/24", "192.168.180.10", "udp", 500,
         "Allow IKE VPN negotiation (UDP 500) from 10.180.2.0/24 to 192.168.180.10."),
        ("P24", "ACCEPT", "vi", "10.190.4.0/22", "192.168.190.15", "tcp", 5900,
         "Mặc định cho phép, chặn giao thức VNC (TCP 5900) từ 10.190.4.0/22 đến 192.168.190.15."),
        ("P25", "DROP", "en", "10.200.0.0/24", "192.168.200.20", "tcp", 9090,
         "Permit Prometheus scraping (TCP 9090) from monitoring subnet 10.200.0.0/24 to 192.168.200.20."),
    ]
    for pid, dp, lang, src, dst, proto, port, nl in simple_specs:
        policies.append(_mk_policy(pid, "simple", dp, nl, _single_tests(src, dst, proto, port, dp), lang))

    # -------------------------------------------------------------------------
    # 2. MULTI_RULE & MULTI-TIER EXCEPTIONS (35 policies: P26-P60)
    # -------------------------------------------------------------------------
    # 2a. 10x single-exception on /24 (P26-P35)
    for idx in range(10):
        n = idx + 1
        pid = f"P{26 + idx:02d}"
        snet = f"10.10.{n}.0/24"
        exc = f"10.10.{n}.50"
        ok_ip = f"10.10.{n}.51"
        dst = f"192.168.10.{n}"
        port = 80 if idx % 2 == 0 else 443
        svc = "HTTP" if port == 80 else "HTTPS"
        if idx % 2 == 0:
            dp = "DROP"
            nl = f"Cho phép {snet} truy cập {svc} (TCP {port}) đến {dst}, ngoại trừ chặn riêng {exc}."
            tests = [
                pkt(exc, dst, "tcp", port, "DENY"),
                pkt(ok_ip, dst, "tcp", port, "ALLOW"),
                pkt(f"10.10.{n}.1", dst, "tcp", port, "ALLOW"),
                pkt(f"10.10.{n}.254", dst, "tcp", port, "ALLOW"),
                pkt(f"10.10.{n+50}.10", dst, "tcp", port, "DENY"),
                pkt(ok_ip, dst, "tcp", port + 1, "DENY"),
                pkt(ok_ip, dst, "udp", port, "DENY"),
                pkt(dst, ok_ip, "tcp", port, "DENY"),
            ]
            lang = "vi"
        else:
            dp = "ACCEPT"
            nl = f"Default allow. Block {snet} from {svc} (TCP {port}) on {dst}, except allow host {exc}."
            tests = [
                pkt(exc, dst, "tcp", port, "ALLOW"),
                pkt(ok_ip, dst, "tcp", port, "DENY"),
                pkt(f"10.10.{n}.1", dst, "tcp", port, "DENY"),
                pkt(f"10.10.{n}.254", dst, "tcp", port, "DENY"),
                pkt(f"10.10.{n+50}.10", dst, "tcp", port, "ALLOW"),
                pkt(ok_ip, dst, "tcp", port + 1, "ALLOW"),
                pkt(ok_ip, dst, "udp", port, "ALLOW"),
                pkt(dst, ok_ip, "tcp", port, "ALLOW"),
            ]
            lang = "en"
        policies.append(_mk_policy(pid, "multi_rule", dp, nl, tests, lang))

    # 2b. 10x 3-tier nested exception: /22 -> /24 -> /32 (P36-P45)
    for idx in range(10):
        n = idx + 1
        base_oct = 4 * n  # 4, 8, 12, ... -> valid /22
        pid = f"P{36 + idx:02d}"
        c22 = f"10.20.{base_oct}.0/22"
        c24 = f"10.20.{base_oct + 1}.0/24"
        host = f"10.20.{base_oct + 1}.42"
        sibling24 = f"10.20.{base_oct + 2}.10"
        outside22 = f"10.20.{base_oct + 4}.1"
        dst = f"192.168.20.{n}"
        port = 443 if idx % 2 == 0 else 22
        if idx % 2 == 0:
            dp = "DROP"
            nl = (f"Cho phép dải {c22} truy cập TCP {port} đến {dst}; "
                  f"tuy nhiên chặn mạng con {c24}, riêng máy {host} vẫn được phép truy cập.")
            tests = [
                pkt(host, dst, "tcp", port, "ALLOW"),
                pkt(f"10.20.{base_oct + 1}.43", dst, "tcp", port, "DENY"),
                pkt(f"10.20.{base_oct + 1}.1", dst, "tcp", port, "DENY"),
                pkt(sibling24, dst, "tcp", port, "ALLOW"),
                pkt(f"10.20.{base_oct}.1", dst, "tcp", port, "ALLOW"),
                pkt(f"10.20.{base_oct + 3}.254", dst, "tcp", port, "ALLOW"),
                pkt(outside22, dst, "tcp", port, "DENY"),
                pkt(host, dst, "tcp", port + 1, "DENY"),
                pkt(host, dst, "udp", port, "DENY"),
            ]
            lang = "vi"
        else:
            dp = "ACCEPT"
            nl = (f"Default allow. Deny {c22} access to TCP {port} on {dst}, "
                  f"except permit subnet {c24}, but still deny single host {host}.")
            tests = [
                pkt(host, dst, "tcp", port, "DENY"),
                pkt(f"10.20.{base_oct + 1}.43", dst, "tcp", port, "ALLOW"),
                pkt(f"10.20.{base_oct + 1}.1", dst, "tcp", port, "ALLOW"),
                pkt(sibling24, dst, "tcp", port, "DENY"),
                pkt(f"10.20.{base_oct}.1", dst, "tcp", port, "DENY"),
                pkt(f"10.20.{base_oct + 3}.254", dst, "tcp", port, "DENY"),
                pkt(outside22, dst, "tcp", port, "ALLOW"),
                pkt(host, dst, "tcp", port + 1, "ALLOW"),
                pkt(host, dst, "udp", port, "ALLOW"),
            ]
            lang = "en"
        policies.append(_mk_policy(pid, "multi_rule", dp, nl, tests, lang))

    # 2c. 8x port range with excluded hole port (P46-P53)
    for idx in range(8):
        n = idx + 1
        pid = f"P{46 + idx:02d}"
        snet = f"10.30.{n}.0/24"
        dst = f"192.168.30.{n}"
        p_start = 8000 + idx * 100
        p_end = p_start + 80
        hole = p_start + 22
        nl = (f"Cho phep {snet} truy cap dai cong TCP {p_start}:{p_end} tren {dst}, "
              f"nhung chan rieng cong {hole}." if idx % 2 == 0 else
              f"Allow {snet} to reach TCP ports {p_start} through {p_end} on {dst}, except block port {hole}.")
        tests = [
            pkt(f"10.30.{n}.10", dst, "tcp", p_start, "ALLOW"),
            pkt(f"10.30.{n}.10", dst, "tcp", p_end, "ALLOW"),
            pkt(f"10.30.{n}.10", dst, "tcp", hole, "DENY"),
            pkt(f"10.30.{n}.10", dst, "tcp", p_start - 1, "DENY"),
            pkt(f"10.30.{n}.10", dst, "tcp", p_end + 1, "DENY"),
            pkt(f"10.30.{n}.10", dst, "udp", p_start, "DENY"),
            pkt(f"10.30.{n+50}.10", dst, "tcp", p_start, "DENY"),
            pkt(f"10.30.{n}.254", dst, "tcp", hole + 1, "ALLOW"),
        ]
        policies.append(_mk_policy(pid, "multi_rule", "DROP", nl, tests, "vi_ascii" if idx % 2 == 0 else "en"))

    # 2d. 7x multi-service + partial host restriction (P54-P60)
    for idx in range(7):
        n = idx + 1
        pid = f"P{54 + idx:02d}"
        snet = f"10.40.{n}.0/24"
        exc = f"10.40.{n}.99"
        ok_ip = f"10.40.{n}.20"
        dst = f"192.168.40.{n}"
        if idx % 2 == 0:
            nl = (f"Cho phép {snet} truy cập DNS (UDP 53) và HTTPS (TCP 443) tới {dst}; "
                  f"riêng {exc} bị chặn HTTPS nhưng vẫn được dùng DNS.")
            tests = [
                pkt(exc, dst, "tcp", 443, "DENY"),
                pkt(exc, dst, "udp", 53, "ALLOW"),
                pkt(ok_ip, dst, "tcp", 443, "ALLOW"),
                pkt(ok_ip, dst, "udp", 53, "ALLOW"),
                pkt(ok_ip, dst, "tcp", 53, "DENY"),
                pkt(ok_ip, dst, "tcp", 80, "DENY"),
                pkt(f"10.40.{n+50}.20", dst, "tcp", 443, "DENY"),
                pkt(dst, ok_ip, "tcp", 443, "DENY"),
            ]
            lang = "vi"
        else:
            nl = (f"Permit {snet} to access HTTP (TCP 80), HTTPS (TCP 443), and ICMP ping on {dst}; "
                  f"block {exc} from HTTP and ICMP while keeping its HTTPS access allowed.")
            tests = [
                pkt(exc, dst, "tcp", 80, "DENY"),
                pkt(exc, dst, "icmp", None, "DENY"),
                pkt(exc, dst, "tcp", 443, "ALLOW"),
                pkt(ok_ip, dst, "tcp", 80, "ALLOW"),
                pkt(ok_ip, dst, "icmp", None, "ALLOW"),
                pkt(ok_ip, dst, "tcp", 443, "ALLOW"),
                pkt(ok_ip, dst, "tcp", 22, "DENY"),
                pkt(f"10.40.{n+50}.20", dst, "tcp", 80, "DENY"),
            ]
            lang = "en"
        policies.append(_mk_policy(pid, "multi_rule", "DROP", nl, tests, lang))

    # -------------------------------------------------------------------------
    # 3. CONFLICT_UPDATE (30 policies: P61-P90)
    #    ZERO hint keywords ("shadowing", "redundancy", "xung dot", "trung lap")
    #    Long realistic background rulesets (up to 10 existing rules)!
    # -------------------------------------------------------------------------
    def _bg_rules(tag: int, count: int) -> List[str]:
        rules = []
        for k in range(1, count + 1):
            rules.append(
                f"iptables -A FORWARD -s 10.200.{tag}.{k} -d 192.168.200.{k} -p tcp --dport {1000 + k} -j ACCEPT"
            )
        return rules

    # 3a. 12 FULL SHADOWING cases (P61-P72), varied blocking rule positions (E1..E9)
    for idx in range(12):
        n = idx + 1
        pid = f"P{61 + idx:02d}"
        bg_len = 10 if idx >= 4 else 1
        prefix_len = (idx * 2) % bg_len if bg_len > 1 else 0
        block_id = f"E{prefix_len + 1}"
        bg = _bg_rules(n, bg_len)
        snet = f"10.60.{n * 4}.0/22"
        sub = f"10.60.{n * 4 + 1}.0/24"
        sub_ip = f"10.60.{n * 4 + 1}.25"
        sib_ip = f"10.60.{n * 4 + 2}.25"
        out_ip = f"10.60.{n * 4 + 4}.1"
        dst = f"192.168.60.{n}"
        port = 22 if idx % 3 == 0 else (80 if idx % 3 == 1 else 443)
        if idx % 2 == 0:
            dp = "ACCEPT"
            block_rule = f"iptables -A FORWARD -s {snet} -d {dst} -p tcp --dport {port} -j DROP"
            nl = (f"Trên nền quy tắc hiện có, bổ sung quyền cho mạng con {sub} truy cập TCP {port} tới {dst}. "
                  f"Giữ nguyên các quy tắc nền khác và sắp xếp đúng thứ tự xử lý."
                  if idx % 4 == 0 else
                  f"Update the existing ruleset to allow subnet {sub} to reach TCP {port} on {dst}. "
                  f"Preserve all unrelated existing rules and order rules correctly.")
            tests = [
                pkt(sub_ip, dst, "tcp", port, "ALLOW"),
                pkt(f"10.60.{n * 4 + 1}.1", dst, "tcp", port, "ALLOW"),
                pkt(f"10.60.{n * 4 + 1}.254", dst, "tcp", port, "ALLOW"),
                pkt(sib_ip, dst, "tcp", port, "DENY"),
                pkt(f"10.60.{n * 4}.1", dst, "tcp", port, "DENY"),
                pkt(out_ip, dst, "tcp", port, "ALLOW"),
                pkt(sub_ip, dst, "tcp", port + 1, "ALLOW"),
                pkt(sub_ip, dst, "udp", port, "ALLOW"),
            ]
            lang = "vi" if idx % 4 == 0 else "en"
        else:
            dp = "DROP"
            block_rule = f"iptables -A FORWARD -s {snet} -d {dst} -p tcp --dport {port} -j ACCEPT"
            nl = (f"Cap nhat tap luat hien co de chan rieng mang con {sub} truy cap TCP {port} den {dst}. "
                  f"Giu nguyen hanh vi cua cac dai IP khac."
                  if idx % 4 == 1 else
                  f"Modify the current firewall configuration so that {sub} is denied TCP {port} to {dst}, "
                  f"without affecting other traffic allowed by existing rules.")
            tests = [
                pkt(sub_ip, dst, "tcp", port, "DENY"),
                pkt(f"10.60.{n * 4 + 1}.1", dst, "tcp", port, "DENY"),
                pkt(f"10.60.{n * 4 + 1}.254", dst, "tcp", port, "DENY"),
                pkt(sib_ip, dst, "tcp", port, "ALLOW"),
                pkt(f"10.60.{n * 4}.1", dst, "tcp", port, "ALLOW"),
                pkt(out_ip, dst, "tcp", port, "DENY"),
                pkt(sub_ip, dst, "tcp", port + 1, "DENY"),
                pkt(sub_ip, dst, "udp", port, "DENY"),
            ]
            lang = "vi_ascii" if idx % 4 == 1 else "en"
        existing = bg[:prefix_len] + [block_rule] + bg[prefix_len + 1:] if bg_len > 1 else [block_rule]
        conf = [{
            "type": "SHADOWING",
            "blocking_rule_id": block_id,
            "affected_rule_id": "N1",
            "explanation": f"Rule {block_id} covers {sub} with opposite action against requested rule N1.",
        }]
        policies.append(_mk_policy(pid, "conflict_update", dp, nl, tests, lang, existing=existing, conf=conf))

    # 3b. 10 FULL REDUNDANCY cases (P73-P82), varied blocking rule positions (E1..E9)
    for idx in range(10):
        n = idx + 1
        pid = f"P{73 + idx:02d}"
        bg_len = 10 if idx >= 3 else 1
        prefix_len = (idx * 3) % bg_len if bg_len > 1 else 0
        block_id = f"E{prefix_len + 1}"
        bg = _bg_rules(20 + n, bg_len)
        snet = f"10.70.{n * 4}.0/22"
        sub = f"10.70.{n * 4 + 2}.0/24"
        sub_ip = f"10.70.{n * 4 + 2}.15"
        sib_ip = f"10.70.{n * 4 + 1}.15"
        out_ip = f"10.70.{n * 4 + 4}.1"
        dst = f"192.168.70.{n}"
        port = 3306 if idx % 2 == 0 else 443
        if idx % 2 == 0:
            dp = "DROP"
            block_rule = f"iptables -A FORWARD -s {snet} -d {dst} -p tcp --dport {port} -j ACCEPT"
            nl = (f"Thêm yêu cầu cho phép mạng con {sub} truy cập TCP {port} tới {dst} "
                  f"vào cấu hình firewall hiện tại và giữ tập luật gọn nhất."
                  if idx % 4 == 0 else
                  f"Add a policy permitting {sub} to reach TCP {port} on {dst} given the existing ruleset. "
                  f"Keep the resulting ruleset minimal.")
            tests = [
                pkt(sub_ip, dst, "tcp", port, "ALLOW"),
                pkt(f"10.70.{n * 4 + 2}.1", dst, "tcp", port, "ALLOW"),
                pkt(sib_ip, dst, "tcp", port, "ALLOW"),
                pkt(f"10.70.{n * 4}.1", dst, "tcp", port, "ALLOW"),
                pkt(out_ip, dst, "tcp", port, "DENY"),
                pkt(sub_ip, dst, "tcp", port + 1, "DENY"),
                pkt(sub_ip, dst, "udp", port, "DENY"),
                pkt(dst, sub_ip, "tcp", port, "DENY"),
            ]
            lang = "vi" if idx % 4 == 0 else "en"
        else:
            dp = "ACCEPT"
            block_rule = f"iptables -A FORWARD -s {snet} -d {dst} -p tcp --dport {port} -j DROP"
            nl = (f"Bo sung yeu cau chan mang con {sub} ket noi TCP {port} den {dst} "
                  f"tren nen cau hinh dang chay, dam bao tap luat toi gian."
                  if idx % 4 == 1 else
                  f"Ensure {sub} is blocked from accessing TCP {port} on {dst} on top of the current ruleset, "
                  f"avoiding unnecessary rules.")
            tests = [
                pkt(sub_ip, dst, "tcp", port, "DENY"),
                pkt(f"10.70.{n * 4 + 2}.1", dst, "tcp", port, "DENY"),
                pkt(sib_ip, dst, "tcp", port, "DENY"),
                pkt(f"10.70.{n * 4}.1", dst, "tcp", port, "DENY"),
                pkt(out_ip, dst, "tcp", port, "ALLOW"),
                pkt(sub_ip, dst, "tcp", port + 1, "ALLOW"),
                pkt(sub_ip, dst, "udp", port, "ALLOW"),
                pkt(dst, sub_ip, "tcp", port, "ALLOW"),
            ]
            lang = "vi_ascii" if idx % 4 == 1 else "en"
        existing = bg[:prefix_len] + [block_rule] + bg[prefix_len + 1:] if bg_len > 1 else [block_rule]
        conf = [{
            "type": "REDUNDANCY",
            "blocking_rule_id": block_id,
            "affected_rule_id": "N1",
            "explanation": f"Rule {block_id} already covers {sub} with the same action as requested rule N1.",
        }]
        policies.append(_mk_policy(pid, "conflict_update", dp, nl, tests, lang, existing=existing, conf=conf))

    # 3c. 8 Clean non-conflicting updates on long backgrounds (P83-P90)
    for idx in range(8):
        n = idx + 1
        pid = f"P{83 + idx:02d}"
        bg = _bg_rules(50 + n, 8)
        snet = f"10.80.{n}.0/24"
        dst = f"192.168.80.{n}"
        port = 8443 if idx % 2 == 0 else 5432
        dp = "DROP" if idx % 2 == 0 else "ACCEPT"
        act_word = "ALLOW" if dp == "DROP" else "DENY"
        other_word = "DENY" if dp == "DROP" else "ALLOW"
        nl = (f"Bổ sung quy tắc mới trên nền hiện có: {'cho phép' if dp == 'DROP' else 'chặn'} {snet} "
              f"truy cập TCP {port} đến {dst}. Giữ nguyên toàn bộ các quy tắc nền."
              if idx % 2 == 0 else
              f"Append a new policy on top of the existing ruleset: {'allow' if dp == 'DROP' else 'block'} "
              f"{snet} to TCP {port} on {dst}, preserving every existing rule.")
        tests = [
            pkt(f"10.80.{n}.1", dst, "tcp", port, act_word),
            pkt(f"10.80.{n}.254", dst, "tcp", port, act_word),
            pkt(f"10.80.{n+50}.1", dst, "tcp", port, other_word),
            pkt(f"10.80.{n}.1", dst, "tcp", port + 1, other_word),
            pkt(f"10.80.{n}.1", dst, "udp", port, other_word),
            pkt(dst, f"10.80.{n}.1", "tcp", port, other_word),
            pkt(f"10.200.{50+n}.1", f"192.168.200.{1}", "tcp", 1001, "ALLOW"),
            pkt(f"10.200.{50+n}.2", f"192.168.200.{2}", "tcp", 1002, "ALLOW"),
        ]
        policies.append(_mk_policy(pid, "conflict_update", dp, nl, tests, "vi" if idx % 2 == 0 else "en", existing=bg, conf=[]))

    # -------------------------------------------------------------------------
    # 4. NETWORK_CONTEXT POLICIES (2 policies: P91-P92)
    # -------------------------------------------------------------------------
    policies.append(_mk_policy(
        "P91",
        "multi_rule",
        "DROP",
        "Cho phép vùng mạng office_lan truy cập HTTPS (TCP 443) đến web_dmz, "
        "nhưng chặn guest_subnet, ngoại trừ máy admin_pc vẫn được phép truy cập.",
        [
            pkt("10.91.2.10", "192.168.91.10", "tcp", 443, "ALLOW"),
            pkt("10.91.2.11", "192.168.91.10", "tcp", 443, "DENY"),
            pkt("10.91.2.1", "192.168.91.10", "tcp", 443, "DENY"),
            pkt("10.91.0.1", "192.168.91.10", "tcp", 443, "ALLOW"),
            pkt("10.91.3.254", "192.168.91.10", "tcp", 443, "ALLOW"),
            pkt("10.91.4.1", "192.168.91.10", "tcp", 443, "DENY"),
            pkt("10.91.2.10", "192.168.91.10", "tcp", 80, "DENY"),
            pkt("10.91.2.10", "192.168.91.10", "udp", 443, "DENY"),
        ],
        "vi",
        network_context={
            "office_lan": "10.91.0.0/22",
            "guest_subnet": "10.91.2.0/24",
            "admin_pc": "10.91.2.10",
            "web_dmz": "192.168.91.10",
        },
    ))

    policies.append(_mk_policy(
        "P92",
        "conflict_update",
        "ACCEPT",
        "On top of the existing ruleset, allow finance_vlan to access PostgreSQL (TCP 5432) "
        "on db_server while keeping branch_net blocked.",
        [
            pkt("10.92.1.15", "192.168.92.5", "tcp", 5432, "ALLOW"),
            pkt("10.92.1.1", "192.168.92.5", "tcp", 5432, "ALLOW"),
            pkt("10.92.1.254", "192.168.92.5", "tcp", 5432, "ALLOW"),
            pkt("10.92.2.15", "192.168.92.5", "tcp", 5432, "DENY"),
            pkt("10.92.0.1", "192.168.92.5", "tcp", 5432, "DENY"),
            pkt("10.92.4.1", "192.168.92.5", "tcp", 5432, "ALLOW"),
            pkt("10.92.1.15", "192.168.92.5", "tcp", 5433, "ALLOW"),
            pkt("10.92.1.15", "192.168.92.5", "udp", 5432, "ALLOW"),
        ],
        "en",
        existing=["iptables -A FORWARD -s 10.92.0.0/22 -d 192.168.92.5 -p tcp --dport 5432 -j DROP"],
        conf=[{
            "type": "SHADOWING",
            "blocking_rule_id": "E1",
            "affected_rule_id": "N1",
            "explanation": "Rule E1 blocks branch_net (10.92.0.0/22) and shadows the new allow rule for finance_vlan (10.92.1.0/24).",
        }],
        network_context={
            "branch_net": "10.92.0.0/22",
            "finance_vlan": "10.92.1.0/24",
            "db_server": "192.168.92.5",
        },
    ))

    return policies


def main():
    policies = build_policies()
    out = ROOT / "data" / "policies.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(policies, ensure_ascii=False, indent=2), encoding="utf-8")
    total_pkts = sum(len(p["packet_tests"]) for p in policies)
    val_pkts = sum(len(p["validation_tests"]) for p in policies)
    hold_pkts = sum(len(p["holdout_tests"]) for p in policies)
    print(f"[OK] Generated {len(policies)} policies | {total_pkts} packets (val={val_pkts}, holdout={hold_pkts}) -> {out}")


if __name__ == "__main__":
    main()
