# SPDX-License-Identifier: GPL-3.0-only
"""Vérification de la comparaison hors ligne sur topologies synthétiques."""

import json
import unittest
from copy import deepcopy

from test_routing import ROOT, route, rule
from tools.compare_paths import compare


class ComparePaths(unittest.TestCase):
    def setUp(self):
        self.flow = dict(
            device="A", src="192.0.2.1", dst="198.51.100.8", proto="tcp", port=443
        )
        prefix = "198.51.100.0/24"
        self.topology = {
            "routes": [
                route("A", prefix, "B"),
                route("A", prefix, "C"),
                route("B", prefix),
                route("C", prefix),
            ]
        }
        self.rules = [rule(key) for key in "ABC"]
        self.before = (self.topology, self.rules)

    def test_order_and_timestamp_are_not_path_changes(self):
        topo = deepcopy(self.topology)
        topo["routes"].reverse()
        topo["routes"][0]["observed_at"] = "2026-12-29T10:00:00+00:00"
        result = compare(self.before, (topo, self.rules), **self.flow)
        self.assertIs(result["changed"], False)
        self.assertEqual(result["before"]["distinct"], 2)

    def test_denial_changes_one_branch(self):
        rules = deepcopy(self.rules)
        rules[1]["action"] = "deny"
        result = compare(self.before, (self.topology, rules), **self.flow)
        self.assertIs(result["changed"], True)
        self.assertEqual([p["status"] for p in result["only_after"]], ["denied"])
        self.assertEqual([p["status"] for p in result["only_before"]], ["delivered"])

    def test_partial_or_unknown_is_never_equivalent(self):
        result = compare(self.before, self.before, **self.flow, max_paths=1)
        self.assertTrue(result["before"]["truncated"])
        self.assertIsNone(result["changed"])
        self.flow["device"] = None
        result = compare(self.before, self.before, **self.flow)
        self.assertEqual(result["before"]["statuses"], ["unknown_source"])
        self.assertIsNone(result["changed"])

    def test_bigip_member_change_without_status_change(self):
        topo = json.loads((ROOT / "examples/topology.json").read_text(encoding="utf-8"))
        rules = json.loads((ROOT / "demo.json").read_text(encoding="utf-8"))
        other = deepcopy(topo)
        members = other["virtuals"][0]["members"]
        members[0]["state"], members[1]["state"] = "down", "up"
        result = compare(
            (topo, rules),
            (other, rules),
            device=None,
            src="10.90.0.5",
            dst="192.0.2.200",
            proto="tcp",
            port=443,
        )
        self.assertIs(result["changed"], True)
        self.assertEqual(result["before"]["statuses"], result["after"]["statuses"])
        self.assertEqual(result["only_after"][0]["flow"]["dst"], "10.91.0.9")
