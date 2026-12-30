# SPDX-License-Identifier: GPL-3.0-only
"""Essais de franchissement entre politiques et tables de routage isolées."""

import unittest
from copy import deepcopy

import routing
from test_routing import route, rule


def run_flow(topology, rules=(), *, start="A", ipv6=False):
    src, dst = (
        ("2001:db8:1::1", "2001:db8:2::1") if ipv6 else ("192.0.2.1", "198.51.100.10")
    )
    return routing.trace(topology, list(rules), start, src, dst, "tcp", 443)


class Vsys(unittest.TestCase):
    def setUp(self):
        self.rules = [
            rule(device, origin={"vendor": "PAN-OS", "ref": "rule-" + device})
            for device in "AB"
        ]
        self.topology = {
            "devices": ["A", "B"],
            "profiles": {
                device: {
                    "kind": "firewall",
                    "technology": "palo-alto-panos",
                    "chassis": "PA",
                    "vsys": "vsys" + device,
                    "virtual_router": "vr" + device,
                }
                for device in "AB"
            },
            "routes": [
                dict(
                    route("A", "198.51.100.0/24", "B"),
                    context_link="to-B",
                    source_zone="ext-B",
                    target_zone="ext-A",
                    protocol="static",
                ),
                route("B", "198.51.100.0/24"),
            ],
        }
        self.topology["profiles"]["A"].update(from_zone="trust", to_zone="ext-B")
        self.topology["profiles"]["B"].update(from_zone="ext-A", to_zone="dmz")

    def test_scoped_policies(self):
        result = run_flow(self.topology, self.rules)
        self.assertEqual(result["status"], "delivered")
        a, b = result["hops"]
        self.assertEqual(
            [h["policy"]["origin"]["ref"] for h in (a, b)], ["rule-A", "rule-B"]
        )
        self.assertEqual(a["steps"][-1], "context_link")
        self.assertEqual(a["context_link"]["source_zone"], "ext-B")
        self.assertEqual(a["context_link"]["target_router"], "vrB")
        self.assertEqual(a["output"], b["input"])
        self.rules[1]["action"] = "deny"
        result = run_flow(self.topology, self.rules)
        self.assertEqual(result["status"], "denied")
        self.assertEqual(result["hops"][1]["steps"][-1], "policy")
        self.rules[0]["action"] = "deny"
        (first,) = run_flow(self.topology, self.rules)["hops"]
        self.assertNotIn("context_link", first)

    def test_shared_router_ipv6_implicit_deny(self):
        self.topology["profiles"]["B"]["virtual_router"] = "vrA"
        for item in self.topology["routes"]:
            item["prefix"] = "2001:db8:2::/64"
        self.rules[0].update(src="any6", dst="any6")
        result = run_flow(self.topology, self.rules[:1], ipv6=True)
        self.assertEqual(result["status"], "denied")
        self.assertIsNone(result["hops"][1]["policy"]["id"])
        self.rules[1].update(src="any6", dst="any6")
        self.assertEqual(
            run_flow(self.topology, self.rules, ipv6=True)["status"], "delivered"
        )

    def test_invalid_profiles_and_links(self):
        routing.normalize(self.topology, self.rules)
        for changes in (
            {"vsys": "vsysA"},
            {"chassis": "other"},
            {"from_zone": "other"},
            {"to_zone": " "},
            {"filter": "unknown"},
            {"route_domain": 1},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                bad = deepcopy(self.topology)
                bad["profiles"]["B"].update(changes)
                routing.normalize(bad, self.rules)
        for field in ("context_link", "source_zone", "target_zone"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                bad = deepcopy(self.topology)
                del bad["routes"][0][field]
                routing.normalize(bad, self.rules)
        del self.topology["profiles"]["A"]["from_zone"]
        with self.assertRaises(ValueError):
            routing.normalize(self.topology, self.rules)

    def test_graph(self):
        graph = routing.graph(self.topology, self.rules)
        node = next(n for n in graph["nodes"] if n["label"] == "A")
        self.assertEqual(node["vsys"], "vsysA")
        self.assertEqual(graph["edges"][0]["target_zone"], "ext-A")


class RouteDomains(unittest.TestCase):
    def setUp(self):
        self.topology = {
            "devices": list("ABC"),
            "profiles": {
                device: {
                    "kind": "bigip",
                    "filter": "none",
                    "technology": "f5-bigip-ltm",
                    "chassis": "LTM",
                    "route_domain": number,
                }
                for device, number in zip("ABC", [10, 0, 20], strict=True)
            },
            "routes": [route(device, "203.0.113.0/24") for device in "BC"],
            "virtuals": [
                {
                    "device": "A",
                    "id": "web",
                    "pool": "pool",
                    "vip": "198.51.100.10",
                    "proto": "tcp",
                    "port": 443,
                    "members": [{"ip": "203.0.113.2", "state": "up", "port": 8443}],
                }
            ],
        }
        self.profiles = self.topology["profiles"]
        self.profiles["A"]["parent"] = "B"
        self.vip = self.topology["virtuals"][0]

    def test_parent_preserves_translation(self):
        self.vip["snat"] = ["203.0.113.6"]
        result = run_flow(self.topology)
        self.assertEqual(result["status"], "delivered")
        a, b = result["hops"]
        self.assertIsNone(a["route"])
        self.assertEqual(a["context_link"]["reason"], "parent")
        self.assertEqual(a["context_link"]["to"], "RD 0")
        self.assertEqual(a["output"], b["input"])
        self.assertEqual(b["input"]["port"], 8443)
        self.assertEqual(b["input"]["src"], "203.0.113.6")
        self.assertNotIn("vip", b["steps"])
        self.topology["routes"].append(route("A", "0.0.0.0/0"))
        self.assertEqual(len(run_flow(self.topology)["hops"]), 1)

    def test_parent_chain_and_no_sibling_leak(self):
        self.topology["routes"].pop(0)
        self.assertEqual(run_flow(self.topology)["status"], "no_route")
        self.profiles["B"]["parent"] = "C"
        self.assertEqual(
            [h["device"] for h in run_flow(self.topology)["hops"]], list("ABC")
        )
        self.profiles["C"]["parent"] = "A"
        with self.assertRaises(ValueError):
            routing.normalize(self.topology, [])

    def test_member_overrides_local_route(self):
        self.topology["routes"].append(route("A", "203.0.113.0/24"))
        self.vip["members"][0]["route_domain"] = 20
        self.vip["snat"] = "automap"
        result = run_flow(self.topology)
        self.assertEqual(result["status"], "denied")
        (first,) = result["hops"]
        self.assertTrue(first["context_link"]["blocked"])
        self.assertEqual(first["context_link"]["reason"], "member")
        self.assertNotIn("snat", first["steps"])
        graph = routing.graph(self.topology, [])
        implicit = {e["reason"]: e for e in graph["edges"] if "reason" in e}
        self.assertTrue(implicit["member"]["blocked"])
        self.assertFalse(implicit["parent"]["blocked"])
        del self.vip["snat"]
        for src, dst in ((True, False), (False, True), (False, False)):
            self.profiles["A"]["strict_isolation"] = src
            self.profiles["C"]["strict_isolation"] = dst
            result = run_flow(self.topology)
            self.assertEqual(result["status"], "denied" if src or dst else "delivered")
        self.assertEqual(result["hops"][1]["device"], "C")

    def test_overlapping_prefix_and_ambiguous_source(self):
        self.topology["routes"].extend(route(d, "192.0.2.0/24") for d in "AB")
        graph = routing.graph(self.topology, [])
        keys = {n["id"] for n in graph["nodes"] if n["label"] == "192.0.2.0/24"}
        self.assertEqual(len(keys), 2)
        self.assertEqual(
            run_flow(self.topology, start=None)["status"], "ambiguous_source"
        )
        self.assertEqual(run_flow(self.topology)["status"], "delivered")

    def test_explicit_ipv6_and_loop(self):
        self.profiles["A"]["kind"] = "router"
        self.topology["virtuals"] = []
        self.topology["routes"] = [
            dict(route("A", "::/0", "C"), context_link="backend"),
            route("C", "2001:db8:2::/64"),
        ]
        self.assertEqual(run_flow(self.topology, ipv6=True)["status"], "denied")
        for device in "AC":
            self.profiles[device]["strict_isolation"] = False
        self.assertEqual(run_flow(self.topology, ipv6=True)["status"], "delivered")
        self.topology["routes"][1].update(next_hop="A", context_link="return")
        self.assertEqual(run_flow(self.topology, ipv6=True)["status"], "loop")

    def test_invalid_domain_and_member(self):
        for changes in (
            {"route_domain": False},
            {"route_domain": 0},
            {"route_domain": 65535},
            {"parent": "absent"},
            {"strict_isolation": "false"},
            {"vsys": "vsys1"},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                bad = deepcopy(self.topology)
                bad["profiles"]["A"].update(changes)
                routing.normalize(bad, [])
        self.vip["members"][0]["route_domain"] = 20
        self.profiles["C"]["chassis"] = "other"
        with self.assertRaises(ValueError):
            routing.normalize(self.topology, [])
