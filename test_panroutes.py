# SPDX-License-Identifier: GPL-3.0-only
"""Réponses PAN-OS synthétiques, sans accès réseau."""

import unittest
from datetime import datetime
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

import routing
from connectors import panroutes
from test_routing import rule


def entry(flags="AS", prefix="0.0.0.0/0", hop="192.0.2.1", interface=""):
    return f"<entry><virtual-router>default</virtual-router><destination>{prefix}</destination><nexthop>{hop}</nexthop><flags>{flags}</flags><metric/><interface>{interface}</interface><age>0</age></entry>"


def context_link(**updates):
    return {
        "prefix": "2001:db8:20::/64",
        "observed_next_hop": "vr-dmz",
        "interface": "",
        "next_hop": "FW-DMZ",
        "context_link": "prod-dmz",
        "source_zone": "external-dmz",
        "target_zone": "external-prod",
    } | updates


class Routes(unittest.TestCase):
    def setUp(self):
        self.client = Mock(device="FW", secret="test-key")
        self.opts = {
            "virtual_router": "default",
            "gateways": {"192.0.2.1": "R1", "192.0.2.2": "R2"},
        }

    def read(self, body):
        self.client.request.return_value = f'<response status="success"><result><flags>flags: A</flags>{body}</result></response>'.encode()
        return panroutes.fetch(self.client, self.opts)

    def test_target(self):
        self.opts["target"] = "987654321"
        self.read(entry())
        self.assertTrue(
            self.client.request.call_args.args[1].endswith("&target=987654321")
        )
        self.opts["target"] = "123&cmd=x"
        with self.assertRaises(ValueError):
            self.read(entry())

    def test_read(self):
        rows = self.read(
            entry()
            + entry("B")
            + entry("AC", "192.0.2.0/24", "192.0.2.4")
            + entry("AH", "192.0.2.4/32", "0.0.0.0")
        )
        self.assertEqual([r["next_hop"] for r in rows], ["R1", None, None])
        self.assertEqual(
            [r["protocol"] for r in rows], ["static", "connected", "connected"]
        )
        self.assertEqual(len({r["observed_at"] for r in rows}), 1)
        self.assertIsNotNone(datetime.fromisoformat(rows[0]["observed_at"]).tzinfo)
        method, path = self.client.request.call_args.args
        self.assertEqual(method, "GET")
        self.assertEqual(
            parse_qs(urlsplit(path).query),
            {
                "type": ["op"],
                "cmd": [
                    "<show><routing><route><virtual-router>default</virtual-router></route></routing></show>"
                ],
            },
        )
        self.assertEqual(
            self.client.request.call_args.kwargs["headers"], {"X-PAN-KEY": "test-key"}
        )

    def test_ecmp(self):
        for flag, protocol in [("A BE", "bgp"), ("AOiE", "ospf"), ("AO2E", "ospf")]:
            rows = self.read(entry(flag) + entry(flag, hop="192.0.2.2"))
            self.assertEqual([r["next_hop"] for r in rows], ["R1", "R2"])
            self.assertEqual(rows[0]["protocol"], protocol)

    def test_inter_vsys_distinct_router_ipv6(self):
        self.opts["context_links"] = [context_link()]
        rows = self.read(entry() + entry("AS", "2001:db8:20::/64", "vr-dmz"))
        self.assertEqual(rows[0]["next_hop"], "R1")
        self.assertEqual(
            {k: v for k, v in rows[1].items() if k != "observed_at"},
            {
                "device": "FW",
                "prefix": "2001:db8:20::/64",
                "protocol": "static",
                "next_hop": "FW-DMZ",
                "context_link": "prod-dmz",
                "source_zone": "external-dmz",
                "target_zone": "external-prod",
            },
        )

    def test_inter_vsys_shared_router(self):
        self.opts["context_links"] = [
            context_link(
                prefix="198.51.100.0/24",
                observed_next_hop="198.51.100.1",
                interface="ethernet1/2",
            )
        ]
        rows = self.read(
            entry("AC", "192.0.2.0/24", "192.0.2.4", "ethernet1/1")
            + entry("AC", "198.51.100.0/24", "198.51.100.1", "ethernet1/2")
        )
        self.assertIsNone(rows[0]["next_hop"])
        self.assertEqual(rows[1]["next_hop"], "FW-DMZ")
        self.assertEqual(rows[1]["protocol"], "static")

    def test_inter_vsys_trace_evaluates_both_policies(self):
        prefix = "198.51.100.0/24"
        connected = entry("AC", prefix, "198.51.100.1", "ethernet1/2")
        self.opts["context_links"] = [
            context_link(
                prefix=prefix,
                observed_next_hop="198.51.100.1",
                interface="ethernet1/2",
            )
        ]
        collected = self.read(connected)
        self.client.device = "FW-DMZ"
        self.opts.pop("context_links")
        collected += self.read(connected)
        topology = {
            "routes": collected,
            "profiles": {
                device: {
                    "kind": "firewall",
                    "filter": "rules",
                    "technology": "palo-alto-panos",
                    "chassis": "PAN-01",
                    "vsys": vsys,
                    "virtual_router": "default",
                    "from_zone": from_zone,
                    "to_zone": to_zone,
                }
                for device, vsys, from_zone, to_zone in (
                    ("FW", "vsys1", "prod", "external-dmz"),
                    ("FW-DMZ", "vsys2", "external-prod", "dmz"),
                )
            },
        }
        policy = [rule("FW", id="prod-web"), rule("FW-DMZ", "deny", id="dmz-web")]
        trace = routing.trace(
            topology, policy, "FW", "192.0.2.2", "198.51.100.12", "tcp", 443
        )
        self.assertEqual(trace["status"], "denied")
        hops = trace["hops"]
        self.assertEqual([h["policy"]["id"] for h in hops], ["prod-web", "dmz-web"])
        self.assertEqual(hops[0]["context_link"]["name"], "prod-dmz")

    def test_inter_vsys_requires_unique_active_match(self):
        prefix = "198.51.100.0/24"
        self.opts["context_links"] = [
            context_link(prefix=prefix, observed_next_hop="192.0.2.1", interface="eth")
        ]
        matching = entry("AS", prefix, interface="eth")
        for body in (
            entry() + entry("S", prefix, interface="eth"),
            entry("AS", prefix, interface="other"),
            entry("AS", prefix, hop="192.0.2.2", interface="eth"),
            entry("AB", prefix, interface="eth"),
            matching * 2,
        ):
            with self.subTest(body=body), self.assertRaises(ValueError):
                self.read(body)

    def test_inter_vsys_rejects_bad_options_before_request(self):
        for links in (
            {},
            [context_link(source_zone="any")],
            [context_link(target_zone="")],
            [context_link(next_hop="FW")],
            [context_link(prefix="any")],
            [context_link(), context_link(next_hop="OTHER")],
        ):
            with self.subTest(links=links), self.assertRaises(ValueError):
                panroutes.fetch(self.client, dict(self.opts, context_links=links))
        self.client.request.assert_not_called()

    def test_reject(self):
        for body in [
            "",
            entry("S"),
            entry("A?B"),
            entry("AR"),
            entry("AX"),
            entry() + entry(),
            entry(hop="192.0.2.3"),
            entry(prefix="192.0.2.1/24"),
            entry().replace("default", "other"),
            entry().replace("<age>", "<flags>AB</flags><age>"),
            "<msg>error</msg>",
        ]:
            with self.subTest(body=body), self.assertRaises(ValueError):
                self.read(body)

    def test_envelope(self):
        for xml in [
            '<response status="error"/>',
            "<!DOCTYPE x><x/>",
            '<response status="success"><result count="2">'
            + entry()
            + "</result></response>",
        ]:
            self.client.request.return_value = xml.encode()
            with self.assertRaises(ValueError):
                panroutes.fetch(self.client, self.opts)

    def test_options(self):
        with self.assertRaises(ValueError):
            panroutes.fetch(self.client, dict(self.opts, virtual_router="</show>"))
        self.client.request.assert_not_called()
