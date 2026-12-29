from typing import Dict, List, Optional, Tuple
from src.agents.llm_client import call_llm, extract_json
from src.tools.syntax_checker import check_syntax
from src.tools.conflict_detector import (
    detect_conflicts_deterministic,
    detect_internal_conflicts,
)
from src.tools.netns_verifier import verify_policy


def build_agent_prompt(policy: Dict, feedback: str = "") -> str:
    existing = policy.get("existing_rules", [])
    existing_txt = "\n".join(f"  - {r}" for r in existing) if existing else "  (Khong co rule nen)"
    net_ctx = policy.get("network_context") or {}
    ctx_txt = ("\n- Ngu canh mang (network_context):\n" + "\n".join(f"  - {k}: {v}" for k, v in net_ctx.items())) if net_ctx else ""
    fb = f"\n=== PHAN HOI TU TOOL KIEM CHUNG (BAT BUOC SUA) ===\n{feedback}\n" if feedback else ""
    return f"""Ban la AI Firewall Agent sinh va kiem chung tap lenh Linux iptables (chain FORWARD).
- Default policy FORWARD: {policy['default_policy']}{ctx_txt}
- Tap rule hien co (existing_rules):
{existing_txt}
- Yeu cau: "{policy['natural_language']}"
{fb}
Quy dinh:
1. Moi rule bat dau bang "iptables -A FORWARD ..." hop le voi iptables-restore.
2. Rule cu the (IP/subnet nho hon, ngoai le) PHAI dat TRUOC rule tong quat theo first-match.
3. Neu co existing_rules, giu lai cac rule cu can thiet va sap xep dung thu tu voi rule moi; loai bo rule redundancy thua.
4. Chi tra ve DUY NHAT mot JSON:
{{
  "generated_rules": ["iptables -A FORWARD ..."],
  "conflicts": [{{"type": "shadowing" hoac "redundancy", "reason": "ly do"}}],
  "explanation": "giai thich ngan gon"
}}
"""


def _candidate_score(ver: Dict, internal_conf: List[Dict], gen_rules: List[str]) -> Tuple[int, float, int, int]:
    total = max(ver.get("total", 0), 1)
    acc = ver.get("passed", 0) / total if ver.get("total", 0) > 0 else (1.0 if ver.get("syntax_valid") else 0.0)
    return (int(bool(ver.get("syntax_valid"))), acc, -len(internal_conf), -len(gen_rules))


def run_agent(policy: Dict, max_iters: int = 3) -> Dict:
    existing = policy.get("existing_rules", [])
    dp = policy.get("default_policy", "DROP")
    # Strict anti-leakage: only validation_tests may be fed into the retry loop.
    # Never fall back to holdout_tests or packet_tests for LLM feedback.
    val_tests = policy.get("validation_tests", [])
    feedback = ""
    best: Optional[Dict] = None
    best_score: Optional[Tuple[int, float, int, int]] = None

    for it in range(1, max_iters + 1):
        try:
            parsed = extract_json(call_llm(build_agent_prompt(policy, feedback)))
        except Exception as e:
            feedback = f"Loi JSON: {e}. Chi tra ve JSON thuan tuy."
            continue

        gen_rules = parsed.get("generated_rules", []) if isinstance(parsed.get("generated_rules"), list) else []
        llm_conflicts = parsed.get("conflicts", []) if isinstance(parsed.get("conflicts"), list) else []

        syn = check_syntax(gen_rules, default_policy=dp)
        internal_conf = detect_internal_conflicts(gen_rules) if syn["valid"] else []
        # Deterministic conflict detection anchored to fixed existing_rules (ignores LLM self-labels)
        final_conf = detect_conflicts_deterministic(existing, gen_rules) if syn["valid"] else []

        if syn["valid"] and val_tests:
            ver = verify_policy(gen_rules, dp, val_tests)
        elif syn["valid"]:
            ver = {"syntax_valid": True, "error": "", "passed": 0, "total": 0, "details": []}
        else:
            ver = {"syntax_valid": False, "error": syn["error"], "passed": 0, "total": len(val_tests), "details": []}

        candidate = {
            "policy_id": policy["policy_id"],
            "generated_rules": gen_rules,
            "conflicts": final_conf,
            "llm_self_reported_conflicts": llm_conflicts,
            "explanation": parsed.get("explanation", ""),
            "verification_status": {
                "syntax_valid": ver["syntax_valid"],
                "passed_packets": ver["passed"],
                "total_packets": ver["total"],
                "internal_conflicts_remaining": len(internal_conf),
            },
            "iterations": it,
            "error": ver.get("error", ""),
        }
        score = _candidate_score(ver, internal_conf, gen_rules)
        if best is None or score > best_score:
            best = candidate
            best_score = score

        all_val_ok = (ver["total"] == 0) or (ver["passed"] == ver["total"])
        if ver["syntax_valid"] and not ver.get("error") and all_val_ok and not internal_conf:
            return candidate

        lines: List[str] = []
        if not ver["syntax_valid"]:
            lines.append(f"- Loi cu phap: {ver['error']}")
        elif ver.get("error"):
            lines.append(f"- Loi sandbox kiem chung: {ver['error']}")
        for c in internal_conf:
            lines.append(f"- Xung dot noi bo [{c['type']}]: {c['reason']}")
        for fp in [d for d in ver.get("details", []) if not d["ok"]]:
            dport = f":{fp['dport']}" if fp.get("dport") is not None else ""
            lines.append(
                f"- Goi sai: {fp['src_ip']}->{fp['dst_ip']} ({fp['proto']}{dport}) "
                f"mong doi {fp['expected']}, thuc te {fp['actual']}"
            )
        feedback = "\n".join(lines)

    return best or {
        "policy_id": policy["policy_id"],
        "generated_rules": [],
        "conflicts": [],
        "llm_self_reported_conflicts": [],
        "explanation": "",
        "iterations": max_iters,
        "error": "Khong tao duoc ket qua",
    }
