import re
from typing import Dict, List

IP_OR_CIDR_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
PORT_RANGE_RE = re.compile(r"\b(\d{1,5})\s*(?::|through|to|-)\s*(\d{1,5})\b", re.IGNORECASE)
PORT_RE = re.compile(r"\b(?:tcp|udp)\s+(?:port\s+|ports\s+|cổng\s+|cong\s+)?(\d{1,5})\b", re.IGNORECASE)

DENY_KEYWORDS = ("chan ", "chặn ", "block ", "deny ", "drop ")
ALLOW_KEYWORDS = ("cho phep", "cho phép", "allow ", "permit ", "grant ")


def _infer_action(text: str, default_policy: str) -> str:
    low = text.lower()
    if default_policy.upper() == "ACCEPT":
        return "DROP"
    if any(k in low for k in DENY_KEYWORDS) and not any(k in low for k in ALLOW_KEYWORDS):
        return "DROP"
    return "ACCEPT"


def _infer_proto(text: str) -> str:
    low = text.lower()
    if "icmp" in low or "ping" in low:
        return "icmp"
    if "udp" in low:
        return "udp"
    if "tcp" in low:
        return "tcp"
    return "any"


def run_template_baseline(policy: Dict) -> Dict:
    """Rule-based / Regex Baseline 2 (no LLM calls).

    Handles straightforward single-rule policies by extracting source/dest IPs,
    protocol, and port(s) via regex and appending to existing_rules.
    """
    nl = policy.get("natural_language", "")
    dp = policy.get("default_policy", "DROP")
    existing: List[str] = list(policy.get("existing_rules", []))

    ips = IP_OR_CIDR_RE.findall(nl)
    src = ips[0] if len(ips) >= 1 else ""
    dst = ips[1] if len(ips) >= 2 else ""
    proto = _infer_proto(nl)
    action = _infer_action(nl, dp)

    parts = ["iptables -A FORWARD"]
    if src:
        parts.extend(["-s", src])
    if dst:
        parts.extend(["-d", dst])
    if proto != "any":
        parts.extend(["-p", proto])
        if proto in ("tcp", "udp"):
            pr = PORT_RANGE_RE.search(nl)
            if pr and int(pr.group(1)) <= int(pr.group(2)) <= 65535:
                parts.extend(["--dport", f"{pr.group(1)}:{pr.group(2)}"])
            else:
                pm = PORT_RE.search(nl)
                if pm and 1 <= int(pm.group(1)) <= 65535:
                    parts.extend(["--dport", pm.group(1)])
    parts.extend(["-j", action])
    gen_rule = " ".join(parts)

    generated_rules = existing + [gen_rule]
    return {
        "policy_id": policy["policy_id"],
        "generated_rules": generated_rules,
        "conflicts": [],
        "explanation": "Template/regex baseline (single-rule extraction, no LLM).",
        "iterations": 1,
        "error": "",
    }
