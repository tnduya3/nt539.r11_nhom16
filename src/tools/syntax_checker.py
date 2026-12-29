import re, subprocess
from typing import Dict, List

FORBIDDEN = [";", "&&", "||", "|", "`", "$(", ">", "<"]

def normalize_rule(rule: str) -> str:
    r = re.sub(r"^sudo\s+", "", rule.strip())
    r = re.sub(r"^iptables\s+", "", r)
    return re.sub(r"\s+", " ", r)

def build_restore_payload(rules: List[str], default_policy: str = "DROP") -> str:
    dp = "ACCEPT" if str(default_policy).upper() == "ACCEPT" else "DROP"
    return "\n".join(["*filter", ":INPUT ACCEPT [0:0]", f":FORWARD {dp} [0:0]", ":OUTPUT ACCEPT [0:0]", *rules, "COMMIT"]) + "\n"

def check_syntax(rules: List[str], default_policy: str = "DROP", netns: str = "ns_fw") -> Dict:
    if not isinstance(rules, list):
        return {"valid": False, "error": "generated_rules must be a list", "normalized_rules": []}
    norm = []
    for i, raw in enumerate(rules, 1):
        if not isinstance(raw, str) or not raw.strip():
            return {"valid": False, "error": f"Rule #{i} empty", "normalized_rules": []}
        if any(t in raw for t in FORBIDDEN):
            return {"valid": False, "error": f"Rule #{i} forbidden shell token", "normalized_rules": []}
        nr = normalize_rule(raw)
        if not nr.startswith("-A FORWARD "):
            return {"valid": False, "error": f"Rule #{i} must start with -A FORWARD: {nr}", "normalized_rules": []}
        norm.append(nr)
    proc = subprocess.run(
        ["ip", "netns", "exec", netns, "iptables-restore", "--test"],
        input=build_restore_payload(norm, default_policy), text=True, capture_output=True
    )
    if proc.returncode != 0:
        return {"valid": False, "error": (proc.stderr or proc.stdout).strip(), "normalized_rules": norm}
    return {"valid": True, "error": "", "normalized_rules": norm}
