from typing import Dict
from src.agents.llm_client import call_llm, extract_json

def build_baseline_prompt(policy: Dict) -> str:
    existing = policy.get("existing_rules", [])
    existing_txt = "\n".join(f"  - {r}" for r in existing) if existing else "  (Khong co rule nen)"
    net_ctx = policy.get("network_context") or {}
    ctx_txt = ("\n- Ngu canh mang (network_context):\n" + "\n".join(f"  - {k}: {v}" for k, v in net_ctx.items())) if net_ctx else ""
    return f"""Ban la tro ly cau hinh tuong lua Linux iptables (chain FORWARD).
- Default policy cua chain FORWARD: {policy['default_policy']}{ctx_txt}
- Rule hien co (existing_rules):
{existing_txt}
- Yeu cau ngon ngu tu nhien: "{policy['natural_language']}"

Quy dinh:
1. Moi rule phai co dang "iptables -A FORWARD ..." hop le, khong dung -P, -F hay ky tu shell.
2. Neu co existing_rules, kiem tra viec them yeu cau moi co gay "shadowing" hay "redundancy" khong, ghi vao "conflicts", va xuat tap rule cuoi cung dung thu tu.
3. Chi tra ve DUY NHAT mot JSON hop le:
{{
  "generated_rules": ["iptables -A FORWARD ..."],
  "conflicts": [{{"type": "shadowing" hoac "redundancy", "reason": "ly do ngan gon"}}],
  "explanation": "giai thich ngan gon"
}}
"""

def run_baseline(policy: Dict) -> Dict:
    try:
        parsed = extract_json(call_llm(build_baseline_prompt(policy)))
        rules = parsed.get("generated_rules", [])
        conflicts = parsed.get("conflicts", [])
        return {
            "policy_id": policy["policy_id"],
            "generated_rules": rules if isinstance(rules, list) else [],
            "conflicts": conflicts if isinstance(conflicts, list) else [],
            "explanation": parsed.get("explanation", ""),
            "iterations": 1,
            "error": "",
        }
    except Exception as e:
        return {
            "policy_id": policy["policy_id"], "generated_rules": [],
            "conflicts": [], "explanation": "", "iterations": 1, "error": str(e),
        }
