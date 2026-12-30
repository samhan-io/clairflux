# SPDX-License-Identifier: GPL-3.0-only
"""Vérifications de la collecte FortiOS Monitor avec réponses synthétiques."""

import json
import unittest
from datetime import datetime, timedelta
from urllib.parse import parse_qs, urlsplit

from connectors.fortiroutes import fetch


def route(**changes):
    return {
        "type": "static",
        "gateway": "192.0.2.1",
        "ip_mask": "0.0.0.0/0",
        "ip_version": 4,
        "interface": "port1",
        "distance": 10,
        "metric": 0,
        "vrf": 0,
        **changes,
    }


def reply(family, rows, **changes):
    return {
        "status": "success",
        "vdom": "root",
        "action": "select",
        "path": "router",
        "name": f"ipv{family}",
        "http_method": "GET",
        "serial": "FGT0LAB",
        "results": rows,
        **changes,
    }


class Firewall:
    device = "edge"
    secret = "token-fictif"

    def __init__(self, **responses):
        self.responses = responses
        self.calls = []

    def request(self, method, path, headers=None, body=None):
        assert method == "GET" and body is None and self.secret not in path
        assert headers == {
            "Accept": "application/json",
            "Authorization": f"Bearer {self.secret}",
        }
        url = urlsplit(path)
        self.calls.append((url.path, parse_qs(url.query)))
        response = self.responses[url.path.split("/")[-2]]
        return (
            response if isinstance(response, bytes) else json.dumps(response).encode()
        )


class FortiRoutesTests(unittest.TestCase):
    def test_reads_ipv4_and_ipv6_and_maps_connected_and_transit(self):
        firewall = Firewall(
            ipv4=reply(
                4,
                [
                    route(),
                    route(type="connect", gateway="0.0.0.0", ip_mask="192.0.2.0/24"),
                    route(type="bgp", ip_mask="198.51.100.0/24"),
                ],
            ),
            ipv6=reply(
                6,
                [
                    route(
                        type="ospf",
                        gateway="fe80::1",
                        ip_mask="2001:db8:1::/48",
                        ip_version=6,
                    ),
                    route(
                        type="isis",
                        gateway="fe80::1",
                        ip_mask="2001:db8:2::/48",
                        ip_version=6,
                    ),
                ],
            ),
        )
        result = fetch(
            firewall,
            {
                "gateways": {"192.0.2.1": "routeur-4", "fe80::1%port1": "routeur-6"},
                "families": [4, 6],
            },
        )
        self.assertEqual(
            firewall.calls,
            [
                (
                    f"/api/v2/monitor/router/ipv{family}/select",
                    {"vdom": ["root"], "count": ["-1"]},
                )
                for family in (4, 6)
            ],
        )
        self.assertEqual(
            [(item["prefix"], item["next_hop"], item["protocol"]) for item in result],
            [
                ("0.0.0.0/0", "routeur-4", "static"),
                ("192.0.2.0/24", None, "connected"),
                ("198.51.100.0/24", "routeur-4", "bgp"),
                ("2001:db8:1::/48", "routeur-6", "ospf"),
                ("2001:db8:2::/48", "routeur-6", "isis"),
            ],
        )
        for item in result:
            self.assertEqual(item["device"], firewall.device)
            self.assertNotIn("vdom_link", item)
            self.assertEqual(
                datetime.fromisoformat(item["observed_at"]).utcoffset(), timedelta(0)
            )

    def test_routes_across_numbered_and_unnumbered_vdom_links(self):
        firewall = Firewall(
            ipv4=reply(
                4,
                [
                    route(interface="vlink0", gateway="0.0.0.0"),
                    route(interface="vlink0", gateway="", ip_mask="198.51.100.0/24"),
                    route(interface="vlink0", type="bgp", ip_mask="203.0.113.0/24"),
                    route(
                        interface="vlink0",
                        type="connect",
                        gateway="0.0.0.0",
                        ip_mask="192.0.2.0/30",
                    ),
                ],
            ),
            ipv6=reply(
                6,
                [
                    route(
                        interface="vlink0",
                        type="ospf",
                        gateway="fe80::2",
                        ip_mask="2001:db8:20::/64",
                        ip_version=6,
                    ),
                ],
            ),
        )
        result = fetch(
            firewall,
            {
                "families": [4, 6],
                "gateways": {"fe80::2%vlink0": "FG-B"},
                "vdom_links": {"vlink0": "FG-B"},
            },
        )
        self.assertEqual(
            [
                (r["prefix"], r["next_hop"], r["protocol"], r["vdom_link"])
                for r in result
            ],
            [
                ("0.0.0.0/0", "FG-B", "static", "vlink0"),
                ("198.51.100.0/24", "FG-B", "static", "vlink0"),
                ("203.0.113.0/24", "FG-B", "bgp", "vlink0"),
                ("192.0.2.0/30", "FG-B", "vdom_transit", "vlink0"),
                ("2001:db8:20::/64", "FG-B", "ospf", "vlink0"),
            ],
        )

    def test_rejects_conflicting_gateway_and_inter_vdom_link(self):
        cases = (
            (4, "192.0.2.1", "198.51.100.0/24", "192.0.2.1"),
            (6, "fe80::1", "2001:db8::/32", "fe80::1%vlink0"),
        )
        for family, gateway, prefix, key in cases:
            with (
                self.subTest(family=family),
                self.assertRaisesRegex(ValueError, "conflit"),
            ):
                row = route(
                    interface="vlink0",
                    gateway=gateway,
                    ip_mask=prefix,
                    ip_version=family,
                )
                fetch(
                    Firewall(**{f"ipv{family}": reply(family, [row])}),
                    {
                        "families": [family],
                        "gateways": {key: "AUTRE"},
                        "vdom_links": {"vlink0": "FG-B"},
                    },
                )

    def test_rejects_an_invalid_or_truncated_response(self):
        cases = (
            reply(4, []),
            reply(4, [route()], status="error"),
            reply(4, [route()], vdom="another"),
            reply(4, [route()], name="ipv6"),
            reply(4, [route()], limit_reached=True),
            reply(4, [route()], matched_count=2),
            reply(4, [route()], next_idx=1),
            b'{"status":"success","status":"error"}',
        )
        for response in cases:
            with self.subTest(response=response), self.assertRaises(ValueError):
                fetch(Firewall(ipv4=response), {"gateways": {"192.0.2.1": "routeur"}})

    def test_rejects_ambiguous_routes(self):
        cases = (
            [route(), route()],
            [route(type="rip")],
            [route(vrf=2)],
            [route(is_tunnel_route=True)],
            [route(blackhole=True)],
            [route(interface="Null")],
            [route(ip_mask="192.0.2.1/24")],
            [route(ip_version=6)],
            [route(gateway="192.0.2.2")],
            [route(gateway="0.0.0.0", interface="vlink0")],
            [route(gateway="", interface="vlink0")],
            [route(type="connect", gateway="0.0.0.0")],
            [route(type="connect", ip_mask="192.0.2.0/24")],
        )
        for rows in cases:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                fetch(
                    Firewall(ipv4=reply(4, rows)),
                    {"gateways": {"192.0.2.1": "routeur"}},
                )

    def test_equal_cost_routes_ipv4_and_ipv6(self):
        firewall = Firewall(
            ipv4=reply(
                4,
                [
                    route(priority=0),
                    route(priority=0, gateway="192.0.2.2", interface="port2"),
                ],
                vdom="LAN",
            ),
            ipv6=reply(
                6,
                [
                    route(
                        type="ospf",
                        ip_mask="2001:db8:20::/64",
                        ip_version=6,
                        gateway="fe80::1",
                        interface=port,
                        distance=110,
                        metric=20,
                        priority=1,
                    )
                    for port in ("port1", "port2")
                ],
                vdom="LAN",
            ),
        )
        result = fetch(
            firewall,
            {
                "ecmp": True,
                "vdom": "LAN",
                "families": [4, 6],
                "gateways": {
                    "192.0.2.1": "A",
                    "192.0.2.2": "B",
                    "fe80::1%port1": "C",
                    "fe80::1%port2": "D",
                },
            },
        )
        self.assertEqual(
            [(r["prefix"], r["next_hop"], r["protocol"]) for r in result],
            [
                ("0.0.0.0/0", "A", "static"),
                ("0.0.0.0/0", "B", "static"),
                ("2001:db8:20::/64", "C", "ospf"),
                ("2001:db8:20::/64", "D", "ospf"),
            ],
        )
        self.assertTrue(all(query["vdom"] == ["LAN"] for _, query in firewall.calls))

    def test_ecmp_refuses_unequal_incomplete_and_duplicate_routes(self):
        first = route(priority=0)
        second = route(priority=0, gateway="192.0.2.2", interface="port2")
        for ambiguous in (
            first,
            dict(second, distance=20),
            dict(second, metric=1),
            dict(second, priority=1),
            dict(second, type="ospf"),
            {key: value for key, value in second.items() if key != "priority"},
            dict(second, gateway="192.0.2.3"),
            dict(second, gateway=""),
        ):
            with self.subTest(row=ambiguous), self.assertRaises(ValueError):
                fetch(
                    Firewall(ipv4=reply(4, [first, ambiguous])),
                    {"gateways": {"192.0.2.1": "A", "192.0.2.2": "B"}, "ecmp": True},
                )
        with self.assertRaisesRegex(ValueError, "non distincts"):
            fetch(
                Firewall(ipv4=reply(4, [first, second])),
                {"gateways": {"192.0.2.1": "A", "192.0.2.2": "A"}, "ecmp": True},
            )
        for options in ({}, {"ecmp": False}):
            with self.assertRaisesRegex(ValueError, "Plusieurs chemins"):
                fetch(
                    Firewall(ipv4=reply(4, [first, second])),
                    {"gateways": {"192.0.2.1": "A", "192.0.2.2": "B"}, **options},
                )

    def test_validates_options_before_any_request(self):
        cases = (
            {"vdom": "root&count=1"},
            {"families": [4, 4]},
            {"families": ["4"]},
            {"ecmp": 1},
            {"ecmp": "true"},
            {"gateways": {"0.0.0.0": "routeur"}},
            {"gateways": {"192.0.2.1": "edge"}},
            {"gateways": {"fe80::1": "routeur"}},
            {"gateways": {"192.0.2.1": []}},
            {"vdom_links": []},
            {"vdom_links": {"Null": "FG-B"}},
            {"vdom_links": {"vlink0%port1": "FG-B"}},
            {"vdom_links": {"vlink0": "edge"}},
            {"vdom_links": {"vlink0": []}},
        )
        firewall = Firewall()
        for invalid in cases:
            with self.subTest(options=invalid), self.assertRaises(ValueError):
                fetch(firewall, {"gateways": {}, **invalid})
        self.assertEqual(firewall.calls, [])

    def test_rejects_serial_change_across_families(self):
        firewall = Firewall(
            ipv4=reply(4, [route()]),
            ipv6=reply(6, [route()], serial="FGT1LAB"),
        )
        with self.assertRaisesRegex(ValueError, "Équipement modifié"):
            fetch(firewall, {"gateways": {"192.0.2.1": "routeur"}, "families": [4, 6]})
