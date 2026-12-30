# SPDX-License-Identifier: GPL-3.0-only
"""Séparation des politiques FortiGate et validation des liaisons inter-VDOM."""

import unittest

import routing
from test_routing import nat, route, rule


class VdomTest(unittest.TestCase):
    def setUp(self):
        self.origin = {"vendor": "FortiGate", "number": "77"}
        self.rules = [
            rule(
                device,
                id="77",
                origin=self.origin.copy(),
                src="192.0.2.1",
                dst="203.0.113.80",
                proto="tcp",
                port="8443",
            )
            for device in ("A", "B")
        ]
        self.topology = {
            "profiles": {
                device: {
                    "kind": "firewall",
                    "filter": "rules",
                    "technology": "fortinet-fortigate",
                    "chassis": "FG01",
                    "vdom": vdom,
                    "pipeline": "fortigate_central_nat",
                }
                for device, vdom in (("A", "LAN"), ("B", "DMZ"))
            },
            "routes": [
                dict(route("A", "203.0.113.0/24", "B"), vdom_link="vlink0"),
                route("B", "203.0.113.0/24"),
            ],
            "nat": [
                nat(
                    "A",
                    "publication",
                    "203.0.113.80",
                    dst="198.51.100.10",
                    proto="tcp",
                    port="443",
                    translated_port=8443,
                ),
                nat("B", "sortie", "203.0.113.1", "snat", src="192.0.2.1"),
            ],
        }

    def trace(self):
        return routing.trace(
            self.topology, self.rules, "A", "192.0.2.1", "198.51.100.10", "tcp", 443
        )

    def test_translation_across_vdom_link(self):
        result = self.trace()
        self.assertEqual(result["status"], "delivered")
        lan, dmz = result["hops"]
        for hop, vdom in ((lan, "LAN"), (dmz, "DMZ")):
            self.assertEqual(hop["profile"]["vdom"], vdom)
            self.assertEqual(hop["policy"]["origin"], self.origin)
            self.assertEqual(hop["policy"]["action"], "allow")
        self.assertEqual(lan["route"]["vdom_link"], "vlink0")
        self.assertEqual(lan["route"]["next_hop"], "B")
        self.assertIsNone(dmz["route"]["next_hop"])
        self.assertEqual([t["type"] for t in lan["nat"]], ["dnat"])
        self.assertEqual(lan["output"], dmz["input"])
        self.assertEqual(dmz["input"]["dst"], "203.0.113.80")
        self.assertEqual(dmz["input"]["port"], 8443)
        self.assertEqual(dmz["input"]["src"], "192.0.2.1")
        self.assertEqual([t["type"] for t in dmz["nat"]], ["snat"])
        self.assertEqual(result["flow"]["src"], "203.0.113.1")

    def test_same_number_different_decisions(self):
        self.rules[1]["action"] = "deny"
        result = self.trace()
        self.assertEqual(result["status"], "denied")
        lan, dmz = result["hops"]
        self.assertEqual(lan["policy"]["action"], "allow")
        self.assertEqual(dmz["policy"]["action"], "deny")
        self.assertEqual(dmz["policy"]["origin"], self.origin)
        self.assertEqual(dmz["profile"]["vdom"], "DMZ")
        self.assertEqual(dmz["nat"], [])
        self.assertEqual(result["flow"], dmz["input"])

    def test_central_order_and_stops(self):
        lan, dmz = self.trace()["hops"]
        steps = ["dnat", "route", "policy", "snat"]
        self.assertEqual(lan["steps"], steps + ["vdom_link"])
        self.assertEqual(dmz["steps"], steps)
        self.rules[1]["action"] = "deny"
        self.assertEqual(self.trace()["hops"][1]["steps"], steps[:3])
        self.topology["routes"][0]["protocol"] = "vdom_transit"
        self.assertEqual(self.trace()["status"], "unknown_transit")
        self.topology["routes"].pop(0)
        result = self.trace()
        self.assertEqual(result["status"], "no_route")
        self.assertEqual(result["hops"][0]["steps"], steps[:2])

    def test_bad_origin(self):
        for value in (None, [], {"vendor": "FortiGate", "number": "id-1"}):
            self.rules[0]["origin"] = value
            with self.assertRaises(ValueError):
                self.trace()

    def test_invalid_links(self):
        # Vérifier le témoin évite de valider les rejets sur une erreur de schéma.
        routing.normalize(self.topology, self.rules)
        for case in ("inter-chassis", "connected", "missing"):
            with self.subTest(case=case):
                topology = routing.normalize(self.topology, self.rules)
                if case == "inter-chassis":
                    topology["profiles"]["B"]["chassis"] = "FG02"
                elif case == "connected":
                    topology["routes"][1]["vdom_link"] = "vlink0"
                else:
                    del topology["routes"][0]["vdom_link"]
                with self.assertRaises(ValueError):
                    routing.normalize(topology, self.rules)
