# SPDX-License-Identifier: GPL-3.0-only
"""Comparer l'aller et la recherche L3 de retour sur données synthétiques."""

import unittest
from copy import deepcopy
from unittest.mock import patch

import return_path
import routing
from test_routing import nat, route, rule

CLIENT = "192.0.2.9"
SERVER = "198.51.100.10"
LOCAL = "192.0.2.0/24"
REMOTE = "198.51.100.0/24"


class ReturnPath(unittest.TestCase):
    def setUp(self):
        self.rules = [rule("A"), rule("B")]
        self.topology = {
            "devices": ["A", "B", "C"],
            "routes": [
                route("A", REMOTE, "B"),
                route("B", REMOTE),
                route("B", LOCAL, "A"),
                route("A", LOCAL),
            ],
        }
        self.flow = [CLIENT, SERVER, "tcp", 443, 41000]

    def analyze(self, start=None):
        compiled = routing.compile_policy(self.topology, self.rules)
        forward = routing.trace_compiled(compiled, "A", *self.flow)
        saved = deepcopy(forward)
        result = return_path.analyze(compiled, forward, start=start)
        self.assertEqual(forward, saved)
        return result

    def test_longest_prefix_no_filter(self):
        self.topology["routes"].append(route("B", "0.0.0.0/0", "C"))
        self.rules[0]["src"] = CLIENT
        self.rules[1]["src"] = CLIENT
        result = self.analyze()
        self.assertEqual(result["verdict"], "symmetric")
        self.assertEqual(result["expected"], ["B", "A"])
        self.assertIsNone(result["divergence"])
        for hop in result["path"]["hops"]:
            self.assertIsNone(hop["policy"])
            self.assertEqual(hop["steps"], ["route"])

    def test_detour_and_shortcut(self):
        self.topology["routes"].extend(
            [route("B", CLIENT, "C"), route("C", LOCAL, "A")]
        )
        result = self.analyze()
        self.assertEqual(result["verdict"], "asymmetric")
        self.assertEqual(result["observed"], ["B", "C", "A"])
        self.assertEqual(result["divergence"], 1)
        self.assertEqual(self.analyze("C")["divergence"], 0)
        self.topology["routes"][-2]["next_hop"] = None
        self.assertEqual(self.analyze()["divergence"], 1)
        with self.assertRaises(ValueError):
            self.analyze("other")

    def test_missing_ambiguous_loop_limits(self):
        for peer, reason in (("C", "no_route"), ("B", "loop")):
            with self.subTest(peer=peer):
                self.topology["routes"][2]["next_hop"] = peer
                result = self.analyze()
                self.assertEqual(result["verdict"], "unknown")
                self.assertEqual(result["path"]["status"], reason)
        self.topology["routes"].append(route("B", LOCAL, "A"))
        result = self.analyze()
        self.assertEqual(result["verdict"], "unknown")
        self.assertEqual(result["path"]["status"], "ambiguous_route")
        self.assertEqual(result["path"]["hops"][0]["candidate_count"], 2)
        with patch.object(return_path, "MAX_ROUTE_ROWS", 0):
            self.assertEqual(self.analyze()["path"]["status"], "hop_limit")
        self.rules[1]["action"] = "deny"
        self.assertIsNone(self.analyze()["path"])

    def test_double_nat_and_pat(self):
        self.topology["nat"] = [
            nat("A", "web", "203.0.113.1", dst=SERVER, translated_port=8443),
            nat("A", "exit", "203.0.113.2", "snat", src=CLIENT, translated_port=50000),
        ]
        self.topology["routes"] = [
            route("A", "203.0.113.1", "B"),
            route("B", "203.0.113.1"),
            route("B", "203.0.113.2", "A"),
            route("A", LOCAL),
        ]
        result = self.analyze()
        self.assertEqual(result["verdict"], "symmetric")
        a = result["path"]["hops"][1]
        self.assertEqual(a["steps"], ["dnat", "route", "snat"])
        self.assertEqual([n["inverse_of"] for n in a["nat"]], ["snat", "dnat"])
        self.assertEqual(a["input"]["port"], 50000)
        self.assertEqual(
            a["output"],
            {
                "src": SERVER,
                "dst": CLIENT,
                "port": 41000,
                "src_port": 443,
                "proto": "tcp",
            },
        )
        self.flow[-1] = None
        self.assertEqual(self.analyze()["path"]["status"], "unknown_binding")

    def test_cgnat_mapping_and_bypass(self):
        self.topology["nat"] = [
            nat(
                "A",
                "cgn",
                "203.0.113.2",
                "cgnat",
                src=CLIENT,
                src_port=41000,
                proto="tcp",
                translated_port=51000,
            )
        ]
        self.topology["routes"].append(route("B", "203.0.113.2", "A"))
        result = self.analyze()
        self.assertEqual(result["verdict"], "symmetric")
        self.assertEqual(result["path"]["flow"]["port"], 41000)
        self.assertEqual(result["path"]["hops"][-1]["nat"][0]["inverse_of"], "cgnat")
        self.topology["routes"][-1]["next_hop"] = None
        self.assertEqual(self.analyze()["path"]["status"], "unknown_binding")

    def test_ipv6_vdom(self):
        self.rules = [rule(d, src="any6", dst="any6") for d in "AB"]
        self.flow = ["2001:db8:1::1", "2001:db8:2::1", "udp", 53, None]
        self.topology["profiles"] = {
            d: {
                "kind": "firewall",
                "technology": "fortinet-fortigate",
                "chassis": "FG",
                "vdom": d,
            }
            for d in "AB"
        }
        for i, r in enumerate(self.topology["routes"]):
            r["prefix"] = self.flow[1 if i < 2 else 0]
            if r["next_hop"]:
                r["vdom_link"] = "vlink" + r["device"]
        result = self.analyze()
        self.assertEqual(result["verdict"], "symmetric")
        self.assertEqual(result["path"]["hops"][0]["peer_vdom"], "A")
        self.assertIsNone(result["path"]["flow"]["port"])

    def test_inter_vsys(self):
        self.topology["profiles"] = {
            d: {
                "kind": "firewall",
                "technology": "palo-alto-panos",
                "chassis": "PA",
                "vsys": d,
                "virtual_router": "shared",
            }
            for d in "AB"
        }
        for r in self.topology["routes"]:
            if r["next_hop"]:
                r.update(
                    context_link="ext",
                    source_zone="ext-" + r["device"],
                    target_zone="ext-" + r["next_hop"],
                )
        result = self.analyze()
        self.assertEqual(result["verdict"], "symmetric")
        self.assertEqual(
            result["path"]["hops"][0]["context_link"]["source_zone"], "ext-B"
        )

    def test_parent_and_strict_isolation(self):
        self.rules = []
        profiles = self.topology["profiles"] = {
            d: {
                "kind": "router",
                "filter": "none",
                "chassis": "F5",
                "technology": "f5-bigip-ltm",
                "route_domain": i,
            }
            for i, d in enumerate("ABC")
        }
        profiles["A"]["parent"] = "B"
        self.topology["routes"] = [
            route("B", REMOTE),
            dict(route("B", LOCAL, "A"), context_link="explicit"),
            route("A", LOCAL),
        ]
        result = self.analyze()
        self.assertEqual(result["verdict"], "unknown")
        self.assertTrue(result["path"]["hops"][0]["context_link"]["blocked"])
        for p in profiles.values():
            p["strict_isolation"] = False
        self.assertEqual(self.analyze()["verdict"], "symmetric")
        profiles["C"]["parent"] = "B"
        self.assertEqual(
            self.analyze("C")["path"]["hops"][0]["context_link"]["reason"], "parent"
        )

    def test_proxy_unknown(self):
        self.rules = [rule("B")]
        self.topology["profiles"] = {"A": {"kind": "bigip", "filter": "none"}}
        self.topology["virtuals"] = [
            {
                "device": "A",
                "vip": SERVER,
                "port": 443,
                "proto": "tcp",
                "id": "v",
                "pool": "p",
                "members": [{"ip": "198.51.100.11", "port": 8443, "state": "up"}],
            }
        ]
        result = self.analyze()
        self.assertEqual(result["verdict"], "unknown")
        self.assertEqual(result["expected"], ["B", "A"])
        self.assertIsNone(result["path"])

    # Tests de branches avec le même jeu de données que la simulation simple.
    def branches(self, **kw):
        compiled = routing.compile_policy(self.topology, self.rules)
        forward = routing.trace_compiled(compiled, "A", *self.flow)
        saved = deepcopy(forward)
        result = return_path.analyze_paths(compiled, forward, **kw)
        self.assertEqual(forward, saved)
        return result

    def test_nested_return_choices(self):
        self.topology["routes"].extend(
            [
                route("B", LOCAL, "C"),
                route("B", "0.0.0.0/0"),
                route("C", LOCAL, "A"),
                route("C", LOCAL, "B"),
                route("C", LOCAL),
            ]
        )
        self.assertEqual(self.analyze()["path"]["status"], "ambiguous_route")
        result = self.branches()
        self.assertFalse(result["complete"])
        self.assertFalse(result["truncated"])
        self.assertEqual(
            [a["observed"] for a in result["paths"]],
            [["B", "A"], ["B", "C", "A"], ["B", "C"], ["B", "C"]],
        )
        self.assertEqual(
            [a["verdict"] for a in result["paths"]],
            ["symmetric", "asymmetric", "unknown", "asymmetric"],
        )
        self.assertEqual(result["paths"][2]["path"]["status"], "loop")
        self.assertEqual(self.branches(), result)
        self.assertEqual(self.branches(start="A")["paths"], [self.analyze("A")])

    def test_branch_nat_restored_independently(self):
        self.topology["nat"] = [
            nat("A", "exit", "203.0.113.1", "snat", src=CLIENT, translated_port=50000)
        ]
        self.topology["routes"].extend(
            [
                route("B", "203.0.113.1", "A"),
                route("B", "203.0.113.1", "C"),
                route("C", "203.0.113.1", "A"),
            ]
        )
        result = self.branches()
        self.assertTrue(result["complete"])
        self.assertEqual(
            [a["verdict"] for a in result["paths"]], ["symmetric", "asymmetric"]
        )
        for a in result["paths"]:
            self.assertEqual(a["path"]["flow"]["port"], 41000)
            self.assertEqual(a["path"]["hops"][-1]["nat"][0]["inverse_of"], "snat")

    def test_branch_ipv6_vdom(self):
        self.rules = [rule(d, src="any6", dst="any6") for d in "AB"]
        self.flow = ["2001:db8:1::1", "2001:db8:2::1", "udp", 53, None]
        self.topology["profiles"] = {
            d: {
                "kind": "firewall",
                "technology": "fortinet-fortigate",
                "chassis": "FG",
                "vdom": d,
            }
            for d in "AB"
        }
        for i, r in enumerate(self.topology["routes"]):
            r["prefix"] = self.flow[1 if i < 2 else 0]
            if r["next_hop"]:
                r["vdom_link"] = "vlink" + r["device"]
        self.topology["routes"].append(route("B", self.flow[0]))
        result = self.branches()
        self.assertTrue(result["complete"])
        self.assertEqual(result["paths"][0]["path"]["hops"][0]["peer_vdom"], "A")
        self.assertEqual(result["paths"][1]["divergence"], 1)

    def test_shared_budget(self):
        budget = return_path.Budget()
        with patch.object(return_path, "MAX_TOTAL_PATHS", 1):
            self.assertTrue(self.branches(budget=budget)["complete"])
            self.assertEqual(
                self.branches(budget=budget),
                {"paths": [], "complete": False, "truncated": True},
            )
        for name, limit in (
            ("MAX_TOTAL_STEPS", 1),
            ("MAX_SECONDS", 0),
            ("MAX_TOTAL_BYTES", 1),
        ):
            with self.subTest(name=name), patch.object(return_path, name, limit):
                self.assertEqual(
                    self.branches(), {"paths": [], "complete": False, "truncated": True}
                )
        with patch.object(return_path, "MAX_HOPS", 1):
            result = self.branches()
            self.assertTrue(result["truncated"])
            self.assertEqual(result["paths"][0]["path"]["status"], "hop_limit")

    def test_return_fanout(self):
        for i in range(31):
            device = f"external-{i}"
            self.topology["devices"].append(device)
            self.topology["routes"].extend(
                [route("B", LOCAL, device), route(device, LOCAL)]
            )
        self.assertTrue(self.branches()["complete"])
        self.topology["routes"].append(route("B", LOCAL))
        result = self.branches()
        self.assertTrue(result["truncated"])
        self.assertFalse(result["complete"])
        self.assertEqual(len(result["paths"]), 32)
