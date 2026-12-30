# SPDX-License-Identifier: GPL-3.0-only
"""Alternatives de routage, d'accès et de répartition sur données synthétiques."""

import unittest
from unittest.mock import patch

import routing
from test_routing import route, rule

FLOW = ("192.0.2.1", "198.51.100.8", "tcp", 443)
PREFIX = "198.51.100.0/24"


def paths(topology, rules, device="A", **kwargs):
    return routing.trace_paths(topology, rules, device, *FLOW, **kwargs)


class MultiPath(unittest.TestCase):
    def setUp(self):
        self.rules = [rule(key) for key in "ABCD"]
        self.topology = {
            "routes": [
                route("A", PREFIX, "B"),
                route("A", PREFIX, "C"),
                route("A", "0.0.0.0/0", "D"),
                route("B", PREFIX, "A"),
                route("B", PREFIX, "D"),
                route("C", PREFIX),
                route("D", PREFIX),
            ]
        }

    def test_best_prefix_branch_local_loop_and_denial(self):
        self.rules[2]["action"] = "deny"
        compiled = routing.compile_policy(self.topology, self.rules)
        expected = routing.trace_compiled(compiled, "A", *FLOW)
        self.assertEqual(expected["status"], "ambiguous_route")
        result = routing.trace_paths_compiled(compiled, "A", *FLOW)
        self.assertEqual(
            [p["status"] for p in result["paths"]], ["loop", "delivered", "denied"]
        )
        self.assertEqual(
            ["".join(h["device"] for h in p["hops"]) for p in result["paths"]],
            ["AB", "ABD", "AC"],
        )
        self.assertTrue(result["complete"])
        self.assertFalse(result["truncated"])
        self.assertEqual(result, paths(self.topology, self.rules))
        self.assertEqual(expected, routing.trace_compiled(compiled, "A", *FLOW))

    def test_sources_and_limits(self):
        self.topology["routes"].extend(route(d, "192.0.2.0/24") for d in "AC")
        self.assertEqual(
            routing.trace(self.topology, self.rules, None, *FLOW)["status"],
            "ambiguous_source",
        )
        partial = paths(self.topology, self.rules, None, max_paths=3)
        full = paths(self.topology, self.rules, None, max_paths=4)
        self.assertTrue(partial["truncated"])
        self.assertFalse(partial["complete"])
        self.assertEqual(partial["paths"], full["paths"][:3])
        self.assertTrue(full["complete"])
        self.assertEqual(full["paths"][-1]["hops"][0]["device"], "C")
        for bad in [True, 0, 33, 1.5, "2"]:
            with self.subTest(value=bad), self.assertRaises(ValueError):
                paths(self.topology, self.rules, max_paths=bad)

    def test_unknowns_distinct_from_truncation(self):
        self.topology["profiles"] = {"B": {"kind": "router", "filter": "unknown"}}
        result = paths(self.topology, self.rules)
        self.assertEqual(
            [p["status"] for p in result["paths"]], ["unknown_filter", "delivered"]
        )
        self.assertFalse(result["complete"])
        self.assertFalse(result["truncated"])
        unknown = paths(self.topology, self.rules, None)
        self.assertEqual(unknown["paths"][0]["status"], "unknown_source")
        self.assertFalse(unknown["complete"])

    def test_pool_and_route_product(self):
        topology = {
            "devices": ["A"],
            "profiles": {"A": {"kind": "bigip", "filter": "none"}},
            "virtuals": [
                {
                    "device": "A",
                    "vip": FLOW[1],
                    "proto": "tcp",
                    "port": 443,
                    "pool": "test",
                    "id": "v",
                    "members": [
                        {"ip": "203.0.113." + str(i), "port": 8443, "state": state}
                        for i, state in enumerate(("down", "up", "unknown", "up"), 1)
                    ],
                }
            ],
            "routes": [route("A", "203.0.113.0/24", target) for target in ("B", "C")]
            + [route("B", "203.0.113.0/24")],
        }
        rules = [rule("B"), rule("C", action="deny")]
        self.assertEqual(
            routing.trace(topology, rules, "A", *FLOW)["status"], "unknown_member"
        )
        result = paths(topology, rules)
        self.assertEqual(
            [p["status"] for p in result["paths"]],
            ["delivered", "denied", "unknown_member", "delivered", "denied"],
        )
        self.assertEqual(
            result["paths"][2]["hops"][0]["candidates"][0]["ip"], "203.0.113.3"
        )
        self.assertEqual(result["paths"][0]["flow"]["dst"], "203.0.113.2")
        self.assertEqual(result["paths"][-1]["flow"]["dst"], "203.0.113.4")
        self.assertFalse(result["complete"])
        self.assertFalse(result["truncated"])

    def test_ipv6_and_budget(self):
        routes = [route("A", "2001:db8:2::/64", d) for d in ("B", "C")]
        rules = [rule(d, src="any6", dst="any6") for d in "ABC"]
        result = routing.trace_paths(
            {"routes": routes}, rules, "A", "2001:db8::1", "2001:db8:2::1", "tcp", 443
        )
        self.assertEqual(
            [p["status"] for p in result["paths"]], ["no_route", "no_route"]
        )
        for constant, limit in (("MAX_PATH_STEPS", 3), ("MAX_PATH_BYTES", 1)):
            with (
                self.subTest(resource=constant),
                patch.object(routing, constant, limit),
            ):
                result = paths(self.topology, self.rules)
                self.assertEqual(len(result["paths"]), 1)
                self.assertTrue(result["truncated"])
                self.assertFalse(result["complete"])
        with patch.object(routing, "monotonic", side_effect=[0, 5]):
            self.assertEqual(
                paths(self.topology, self.rules),
                {"paths": [], "truncated": True, "complete": False},
            )

    def test_large_fanout(self):
        devices = [f"D{i}" for i in range(48)]
        topology = {"routes": [route("A", PREFIX, d) for d in devices]}
        result = paths(topology, [rule("A")] + [rule(d) for d in devices])
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["paths"]), 32)
