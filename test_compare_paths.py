# SPDX-License-Identifier: GPL-3.0-only
"""Vérification de la comparaison hors ligne sur topologies synthétiques."""

import json
import unittest
from copy import deepcopy
from unittest.mock import patch

from test_routing import ROOT, route, rule
from tools.compare_paths import compare


class ComparePaths(unittest.TestCase):
    def setUp(self):
        self.flow = {
            "device": "A",
            "src": "192.0.2.1",
            "dst": "198.51.100.8",
            "proto": "tcp",
            "port": 443,
        }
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

    def add_returns(self):
        prefix = "192.0.2.0/24"
        self.topology["routes"].extend(
            [route("B", prefix, "A"), route("C", prefix, "A"), route("A", prefix)]
        )

    def test_return_only_change_and_ecmp_order(self):
        self.add_returns()
        other = deepcopy(self.topology)
        other["routes"].append(route("B", "192.0.2.0/24"))
        after = (other, self.rules)
        self.assertFalse(compare(self.before, after, **self.flow)["changed"])
        report = compare(self.before, after, roundtrip=True, **self.flow)
        self.assertIs(report["changed"], True)
        self.assertEqual(report["before"]["return_verdicts"], ["symmetric"])
        self.assertEqual(
            report["after"]["return_verdicts"], ["asymmetric", "symmetric"]
        )
        (branch,) = report["only_after"]
        self.assertEqual(branch["hops"][-1]["device"], "B")
        self.assertEqual(len(branch["returns"]), 2)
        reversed_topo = deepcopy(other)
        reversed_topo["routes"].reverse()
        self.assertIs(
            compare(after, (reversed_topo, self.rules), roundtrip=True, **self.flow)[
                "changed"
            ],
            False,
        )

    def test_return_unknown_and_shared_budget(self):
        report = compare(self.before, self.before, roundtrip=True, **self.flow)
        self.assertIsNone(report["changed"])
        self.assertEqual(report["before"]["return_verdicts"], ["unknown"])
        self.assertFalse(report["before"]["truncated"])
        self.add_returns()
        with patch("return_path.MAX_TOTAL_PATHS", 1):
            report = compare(self.before, self.before, roundtrip=True, **self.flow)
        self.assertIsNone(report["changed"])
        for side in ("before", "after"):
            self.assertTrue(report[side]["truncated"])
            self.assertEqual(report[side]["return_verdicts"], ["symmetric"])

    def test_denied_forward_needs_no_return(self):
        self.add_returns()
        rules = deepcopy(self.rules)
        rules[0]["action"] = "deny"
        report = compare(
            self.before, (self.topology, rules), roundtrip=True, **self.flow
        )
        self.assertIs(report["changed"], True)
        self.assertEqual(report["after"]["return_verdicts"], [])
        self.assertNotIn("returns", report["only_after"][0])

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
