import json
import unittest
from pathlib import Path

from src.tools.packet_generator import eval_packet_first_match, generate_packets_from_rules

ROOT = Path(__file__).resolve().parents[1]


class TestPacketGeneratorFromRules(unittest.TestCase):
    def test_first_match_three_tier_exception(self):
        rules = [
            "iptables -A FORWARD -s 10.20.5.42 -d 192.168.20.1 -p tcp --dport 443 -j ACCEPT",
            "iptables -A FORWARD -s 10.20.5.0/24 -d 192.168.20.1 -p tcp --dport 443 -j DROP",
            "iptables -A FORWARD -s 10.20.4.0/22 -d 192.168.20.1 -p tcp --dport 443 -j ACCEPT",
        ]
        self.assertEqual(eval_packet_first_match(rules, "DROP", {"src_ip": "10.20.5.42", "dst_ip": "192.168.20.1", "proto": "tcp", "dport": 443}), "ALLOW")
        self.assertEqual(eval_packet_first_match(rules, "DROP", {"src_ip": "10.20.5.43", "dst_ip": "192.168.20.1", "proto": "tcp", "dport": 443}), "DENY")
        self.assertEqual(eval_packet_first_match(rules, "DROP", {"src_ip": "10.20.6.10", "dst_ip": "192.168.20.1", "proto": "tcp", "dport": 443}), "ALLOW")
        self.assertEqual(eval_packet_first_match(rules, "DROP", {"src_ip": "10.20.8.1", "dst_ip": "192.168.20.1", "proto": "tcp", "dport": 443}), "DENY")

    def test_generate_packets_labels_match_oracle_and_cover_both_actions(self):
        rules = [
            "iptables -A FORWARD -s 10.91.2.10 -d 192.168.91.10 -p tcp --dport 443 -j ACCEPT",
            "iptables -A FORWARD -s 10.91.2.0/24 -d 192.168.91.10 -p tcp --dport 443 -j DROP",
            "iptables -A FORWARD -s 10.91.0.0/22 -d 192.168.91.10 -p tcp --dport 443 -j ACCEPT",
        ]
        pkts = generate_packets_from_rules(rules, default_policy="DROP", max_packets=12)
        self.assertEqual(len(pkts), 12)
        # Every generated packet must strictly match the ground-truth oracle
        for p in pkts:
            self.assertEqual(p["expected"], eval_packet_first_match(rules, "DROP", p))
        actions = {p["expected"] for p in pkts}
        self.assertEqual(actions, {"ALLOW", "DENY"})

    def test_generate_packets_port_range_edges(self):
        rules = ["iptables -A FORWARD -s 10.4.0.0/24 -d 192.168.4.10 -p tcp --dport 8000:8080 -j ACCEPT"]
        pkts = generate_packets_from_rules(rules, default_policy="DROP", max_packets=12)
        dports = {p["dport"] for p in pkts if p["proto"] == "tcp"}
        self.assertIn(8000, dports)
        self.assertIn(8080, dports)
        self.assertIn(7999, dports)
        self.assertIn(8081, dports)

    def test_generate_packets_icmp_has_none_dport(self):
        rules = ["iptables -A FORWARD -s 10.0.5.0/24 -d 192.168.1.100 -p icmp --icmp-type echo-request -j ACCEPT"]
        pkts = generate_packets_from_rules(rules, default_policy="DROP", max_packets=8)
        self.assertTrue(any(p["proto"] == "icmp" and p["dport"] is None for p in pkts))
        for p in pkts:
            self.assertEqual(p["expected"], eval_packet_first_match(rules, "DROP", p))

    def test_unsupported_negation_raises_instead_of_mislabeling(self):
        rules = ["iptables -A FORWARD ! -s 10.0.1.50 -d 192.168.10.10 -p tcp --dport 80 -j ACCEPT"]
        with self.assertRaises(ValueError):
            eval_packet_first_match(rules, "DROP", {"src_ip": "10.0.1.51", "dst_ip": "192.168.10.10", "proto": "tcp", "dport": 80})

    def test_seed_packet_is_relabeled_by_oracle(self):
        rules = ["iptables -A FORWARD -s 10.0.1.0/24 -d 192.168.10.10 -p tcp --dport 80 -j ACCEPT"]
        wrong_seed = [{"src_ip": "10.0.1.25", "dst_ip": "192.168.10.10", "proto": "tcp", "dport": 80, "expected": "DENY"}]
        pkts = generate_packets_from_rules(rules, default_policy="DROP", max_packets=4, seed_packets=wrong_seed)
        self.assertEqual(pkts[0]["expected"], "ALLOW")


if __name__ == "__main__":
    unittest.main()
