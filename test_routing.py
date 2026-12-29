# SPDX-License-Identifier: GPL-3.0-only

import json
import unittest
from pathlib import Path

import routing

ROOT = Path(__file__).parent


def rule(device, action="allow", **criteria):
    row = {
        "device": device,
        "id": "01",
        "src": "any",
        "dst": "any",
        "proto": "any",
        "port": "any",
        "action": action,
        "enabled": True,
        "log": True,
        "owner": "Test",
    }
    row.update(criteria)
    return row


def route(device, prefix, next_hop=None):
    return {"device": device, "prefix": prefix, "next_hop": next_hop}


def nat(device, rule_id, ip, kind="dnat", **criteria):
    return dict(device=device, id=rule_id, type=kind, translated_ip=ip, **criteria)


class RoutingTest(unittest.TestCase):
    def trace(self, topology, rules, **changes):
        flow = {
            "device": "A",
            "src": "192.0.2.1",
            "dst": "198.51.100.10",
            "proto": "tcp",
            "port": 443,
        }
        flow.update(changes)
        return routing.trace(topology, rules, **flow)

    def test_demo_longest_prefix_with_snat_and_then_dnat(self):
        rules = json.loads((ROOT / "demo.json").read_text(encoding="utf-8-sig"))
        topology = json.loads(
            (ROOT / "examples/topology.json").read_text(encoding="utf-8-sig")
        )
        result = self.trace(
            topology,
            rules,
            device="FW-PAR-01",
            src="10.10.1.5",
            dst="10.20.0.10",
            port="443",
        )
        self.assertEqual(result["status"], "delivered")
        paris, nantes = result["hops"]
        self.assertEqual(paris["route"]["prefix"], "10.20.0.10/32")
        self.assertEqual(paris["policy"]["id"], "PAR-001")
        self.assertEqual(paris["nat"][0]["type"], "snat")
        self.assertEqual(nantes["policy"]["id"], "NTE-001")
        self.assertEqual(nantes["nat"][0]["type"], "dnat")
        self.assertEqual(nantes["input"]["src"], "10.30.1.10")
        self.assertEqual(result["flow"]["dst"], "10.40.0.20")

    def test_dnat_port_and_policy_order(self):
        topology = {
            "routes": [route("A", "203.0.113.0/24")],
            "nat": [
                nat(
                    "A",
                    "port",
                    "203.0.113.80",
                    dst="198.51.100.10",
                    port="443",
                    translated_port=8443,
                )
            ],
        }
        permit = rule("A", dst="203.0.113.80", port="8443", id="permit")
        deny = rule("A", "deny", id="deny")
        delivered = self.trace(topology, [permit, deny])
        self.assertEqual(delivered["status"], "delivered")
        self.assertEqual(delivered["flow"]["port"], 8443)
        denied = self.trace(topology, [deny, permit])
        self.assertEqual(denied["status"], "denied")
        self.assertEqual(denied["hops"][0]["policy"]["id"], "deny")
        self.assertIsNone(denied["hops"][0]["route"])

    def test_distinguishes_denial_missing_route_and_routing_loop(self):
        allowed = [rule("A"), rule("B")]
        self.assertEqual(self.trace({}, allowed)["status"], "no_route")
        self.assertEqual(self.trace({"devices": ["A"]}, [])["status"], "denied")
        topology = {
            "routes": [route("A", "0.0.0.0/0", "B"), route("B", "0.0.0.0/0", "A")]
        }
        result = self.trace(topology, allowed)
        self.assertEqual(result["status"], "loop")
        self.assertEqual([hop["device"] for hop in result["hops"]], ["A", "B"])

    def test_revisiting_device_after_translation_is_not_a_loop(self):
        topology = {
            "routes": [
                route("A", "198.51.100.0/24", "B"),
                route("A", "203.0.113.0/24"),
                route("B", "203.0.113.0/24", "A"),
            ],
            "nat": [nat("B", "rewrite", "203.0.113.9", dst="198.51.100.10")],
        }
        result = self.trace(topology, [rule("A"), rule("B")])
        self.assertEqual(result["status"], "delivered")
        self.assertEqual([hop["device"] for hop in result["hops"]], ["A", "B", "A"])

    def test_equal_routes_and_duplicate_routes(self):
        local = route("A", "198.51.100.0/24")
        next_device = route("A", "198.51.100.0/24", "B")
        policies = [rule("A"), rule("B")]
        self.assertEqual(
            self.trace({"routes": [local, local]}, policies)["status"], "delivered"
        )
        topology = {"routes": [local, next_device]}
        result = self.trace(topology, policies)
        self.assertEqual(result["status"], "ambiguous_route")
        self.assertEqual(result["hops"][0]["candidates"], [local, next_device])
        self.assertEqual(
            routing.graph(topology, policies)["warnings"][0]["code"], "ambiguous_route"
        )

    def test_nat_equivalence_and_conflict(self):
        base = nat("A", "base", "203.0.113.1", port="443")
        same = nat("A", "same", "203.0.113.1", translated_port=443)
        other = nat("A", "other", "203.0.113.1", translated_port=8443)
        topology = {"routes": [route("A", "203.0.113.0/24")], "nat": [base, same]}
        policies = [rule("A")]
        self.assertEqual(self.trace(topology, policies)["status"], "delivered")
        self.assertEqual(routing.graph(topology, policies)["warnings"], [])
        topology["nat"].append(other)
        result = self.trace(topology, policies)
        self.assertEqual(result["status"], "ambiguous_nat")
        self.assertEqual(result["hops"][0]["candidates"][0]["ids"], ["base", "same"])
        self.assertEqual(
            routing.graph(topology, policies)["warnings"][0]["code"], "ambiguous_nat"
        )

    def test_graph_keeps_policy_declarations_separate_from_routes(self):
        topology = {"routes": [route("A", "203.0.113.0/24")]}
        rules = [rule("A", dst="198.51.100.10"), rule("A", id="02", enabled=False)]
        result = routing.graph(topology, rules)
        self.assertIn(
            {
                "id": "device:A",
                "label": "A",
                "type": "device",
                "kind": "firewall",
                "rule_count": 1,
            },
            result["nodes"],
        )
        self.assertEqual(
            [edge["type"] for edge in result["edges"]], ["route", "policy", "policy"]
        )
        nodes = {node["id"] for node in result["nodes"]}
        self.assertTrue(
            all({edge["source"], edge["target"]} <= nodes for edge in result["edges"])
        )

    def test_normalization_and_invalid_input(self):
        topology = {
            "routes": [route("A", "198.51.100.10/24")],
            "nat": [nat("A", "a", "203.0.113.1")],
        }
        expected = routing.normalize(topology, [rule("A")])
        self.assertEqual(expected["routes"][0]["prefix"], "198.51.100.0/24")
        self.assertEqual(expected["nat"][0]["src"], "0.0.0.0/0")
        self.assertEqual(routing.normalize(expected, [rule("A")]), expected)
        for invalid in (
            {"routes": [route("A", "2001:db8::/129")]},
            {"routes": [route("A", "0.0.0.0/0", "unlisted")]},
            {"nat": [nat("A", "a", "203.0.113.1", kind="snat", translated_port=0)]},
            {"nat": [nat("A", "a", "203.0.113.1")] * 2},
        ):
            with self.subTest(topology=invalid), self.assertRaises(ValueError):
                routing.normalize(invalid, [rule("A")])
        with self.assertRaises(ValueError):
            self.trace({}, [rule("A")], port=True)


if __name__ == "__main__":
    unittest.main()
