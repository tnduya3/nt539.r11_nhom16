import json
import sys
import types
import unittest
from unittest.mock import MagicMock, patch

for _mod in ("requests", "dotenv"):
    if _mod not in sys.modules:
        try:
            __import__(_mod)
        except ModuleNotFoundError:
            if _mod == "requests":
                sys.modules[_mod] = types.SimpleNamespace(post=MagicMock())
            else:
                sys.modules[_mod] = types.SimpleNamespace(load_dotenv=lambda *a, **kw: None)

if "scapy" not in sys.modules:
    try:
        import scapy.all  # noqa: F401
    except ModuleNotFoundError:
        scapy_pkg = types.ModuleType("scapy")
        scapy_all = types.ModuleType("scapy.all")
        for _name in ("Ether", "IP", "TCP", "UDP", "ICMP", "raw"):
            setattr(scapy_all, _name, MagicMock())
        scapy_pkg.all = scapy_all
        sys.modules["scapy"] = scapy_pkg
        sys.modules["scapy.all"] = scapy_all

from scripts.interactive_demo import (
    DEFAULT_EXISTING_RULES,
    DEFAULT_NETWORK_CONTEXT,
    infer_default_policy,
    run_query_pipeline,
)


class TestInteractiveDemo(unittest.TestCase):
    def test_infer_default_policy_accept(self):
        with patch("scripts.interactive_demo.call_llm", return_value='{"default_policy": "ACCEPT", "reason": "blacklist"}'):
            dp, reason = infer_default_policy("Chan 10.0.5.5 truy cap cong 22")
        self.assertEqual(dp, "ACCEPT")
        self.assertEqual(reason, "blacklist")

    def test_infer_default_policy_fallback_on_error(self):
        with patch("scripts.interactive_demo.call_llm", side_effect=RuntimeError("API down")):
            dp, reason = infer_default_policy("Allow web")
        self.assertEqual(dp, "DROP")
        self.assertIn("Fallback DROP", reason)

    def test_run_query_pipeline_detects_shadowing_and_verifies_packets(self):
        agent_json = json.dumps({
            "generated_rules": [
                "iptables -A FORWARD -s 10.0.3.0/24 -d 192.168.20.5 -p tcp --dport 5432 -j ACCEPT",
                DEFAULT_EXISTING_RULES[0],
                DEFAULT_EXISTING_RULES[1],
            ],
            "conflicts": [],
            "explanation": "Placed finance_vlan rule before branch_net drop rule.",
        })
        with patch("scripts.interactive_demo.call_llm", side_effect=[
            '{"default_policy": "DROP", "reason": "allow request"}',
            agent_json,
        ]), patch("src.agents.firewall_agent.call_llm", return_value=agent_json), \
             patch("src.agents.firewall_agent.check_syntax", return_value={"valid": True, "error": "", "normalized_rules": []}), \
             patch("scripts.interactive_demo.verify_policy", return_value={
                 "syntax_valid": True, "error": "", "passed": 8, "total": 8, "details": []
             }) as mock_ver:
            res = run_query_pipeline(
                "Cho phep finance_vlan truy cap db_server cong 5432",
                existing_rules=list(DEFAULT_EXISTING_RULES),
                network_context=dict(DEFAULT_NETWORK_CONTEXT),
                max_iters=1,
                max_packets=8,
            )

        self.assertEqual(res["default_policy"], "DROP")
        self.assertEqual(len(res["agent_result"]["conflicts"]), 1)
        self.assertEqual(res["agent_result"]["conflicts"][0]["type"], "SHADOWING")
        self.assertEqual(res["agent_result"]["conflicts"][0]["blocking_rule_id"], "E1")
        self.assertEqual(len(res["generated_packets"]), 8)
        mock_ver.assert_called_once()


if __name__ == "__main__":
    unittest.main()
