# SPDX-License-Identifier: GPL-3.0-only
"""Scénarios FortiGate synthétiques, sans qualification FortiOS."""

import unittest
from copy import deepcopy

import routing
from connectors.fortigate import fetch
from test_api_fortigate import FixtureClient, page, policy, refs
from test_routing import nat, route, rule


class FortigatePipeline(unittest.TestCase):
    def scenario(self, ipv6=False):
        src, public, private, translated = (
            ("2001:db8:1::1", "2001:db8:2::10", "2001:db8:3::80", "2001:db8:4::1")
            if ipv6
            else ("192.0.2.1", "198.51.100.10", "203.0.113.80", "203.0.113.1")
        )
        prefix = "2001:db8:3::/64" if ipv6 else "203.0.113.0/24"
        topology = {
            "devices": ["FG"],
            "profiles": {
                "FG": {
                    "kind": "firewall",
                    "filter": "rules",
                    "technology": "fortinet-fortigate",
                    "pipeline": "fortigate_central_nat",
                }
            },
            "routes": [route("FG", prefix)],
            "nat": [
                nat(
                    "FG",
                    "VIP",
                    private,
                    dst=public,
                    proto="tcp",
                    port="443",
                    translated_port=8443,
                ),
                nat("FG", "SNAT", translated, "snat", src=src),
            ],
        }
        flow = {"device": "FG", "src": src, "dst": public, "proto": "tcp", "port": 443}
        permit = rule("FG", id="accept", src=src, dst=private, proto="tcp", port="8443")
        return topology, flow, permit, private, translated

    def test_allowed_and_denied_after_destination_translation(self):
        for ipv6 in (False, True):
            with self.subTest(ipv6=ipv6):
                topo, flow, permit, private, translated = self.scenario(ipv6)
                result = routing.trace(topo, [permit], **flow)
                (hop,) = result["hops"]
                self.assertEqual(result["status"], "delivered")
                self.assertEqual(hop["steps"], ["dnat", "route", "policy", "snat"])
                self.assertEqual([x["id"] for x in hop["nat"]], ["VIP", "SNAT"])
                self.assertEqual(
                    (
                        hop["policy"]["id"],
                        result["flow"]["src"],
                        result["flow"]["dst"],
                        result["flow"]["port"],
                    ),
                    ("accept", translated, private, 8443),
                )
                for rules in ([dict(permit, action="deny")], []):
                    denied = routing.trace(topo, rules, **flow)
                    (hop,) = denied["hops"]
                    self.assertEqual(denied["status"], "denied")
                    self.assertEqual(hop["steps"], ["dnat", "route", "policy"])
                    self.assertEqual([entry["id"] for entry in hop["nat"]], ["VIP"])
                    self.assertEqual(denied["flow"]["src"], flow["src"])
                    self.assertEqual(
                        (denied["flow"]["dst"], denied["flow"]["port"]), (private, 8443)
                    )

    def test_missing_route_and_ambiguous_dnat_stop_before_policy(self):
        topo, flow, permit, _private, _ = self.scenario()
        no_route = deepcopy(topo)
        no_route["routes"] = []
        result = routing.trace(no_route, [permit], **flow)
        self.assertEqual(result["status"], "no_route")
        self.assertEqual(result["hops"][0]["steps"], ["dnat", "route"])
        self.assertIsNone(result["hops"][0]["policy"])
        ambiguous = deepcopy(topo)
        ambiguous["nat"].append(
            nat(
                "FG",
                "VIP2",
                "203.0.113.81",
                dst=flow["dst"],
                proto="tcp",
                port="443",
                translated_port=8443,
            )
        )
        result = routing.trace(ambiguous, [permit], **flow)
        self.assertEqual(result["status"], "ambiguous_nat")
        self.assertEqual(result["hops"][0]["steps"], ["dnat"])
        self.assertEqual(result["flow"]["dst"], flow["dst"])
        self.assertEqual(result["hops"][0]["nat"], [])

    def test_collector_rejects_later_unsupported_nat_policy(self):
        client = FixtureClient()
        client.answers["firewall/policy", 0] = page(
            [policy(7), policy(8, dstaddr=refs("unknown-vip"))]
        )
        with self.assertRaisesRegex(ValueError, "politique 8"):
            fetch(client, {})
        client.answers["firewall/policy", 0] = page(
            [policy(7), policy(8, nat64="enable")]
        )
        with self.assertRaisesRegex(ValueError, "politique 8"):
            fetch(client, {})
