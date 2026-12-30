# SPDX-License-Identifier: GPL-3.0-only
"""Tests du collecteur FortiGate sans équipement ni réseau."""

import json
import unittest
from urllib.parse import parse_qs, urlsplit

from connectors.fortigate import fetch


def refs(*names):
    return [{"name": name, "q_origin_key": name} for name in names]


def policy(policyid, **updates):
    return {
        "policyid": policyid,
        "srcintf": refs("any"),
        "dstintf": refs("any"),
        "srcaddr": refs("all"),
        "dstaddr": refs("all"),
        "srcaddr6": [],
        "dstaddr6": [],
        "service": refs("ALL"),
        "schedule": "always",
        "action": "accept",
        "status": "enable",
        "logtraffic": "all",
        **updates,
    }


def page(results, **updates):
    return {
        "status": "success",
        "http_status": 200,
        "revision": "stable",
        "http_method": "GET",
        "limit_reached": False,
        "results": results,
        **updates,
    }


class FixtureClient:
    device = "FGT"
    secret = "test-token"
    vdom = "root"

    def __init__(self):
        self.requests = []
        self.answers = {
            ("firewall/policy", 0): page([policy(7)]),
            ("firewall/address", 0): page(
                [
                    {"name": "all", "type": "ipmask", "subnet": "0.0.0.0 0.0.0.0"},
                    {
                        "name": "v4range",
                        "type": "iprange",
                        "start-ip": "192.0.2.3",
                        "end-ip": "192.0.2.5",
                    },
                    {"name": "unsupported", "type": "fqdn", "fqdn": "example.invalid"},
                ]
            ),
            ("firewall/addrgrp", 0): page([]),
            ("firewall/address6", 0): page(
                [
                    {"name": "all", "type": "ipprefix", "ip6": "::/0"},
                    {"name": "v6net", "type": "ipprefix", "ip6": "2001:db8:20::/64"},
                    {
                        "name": "v6range",
                        "type": "iprange",
                        "start-ip": "2001:db8:30::2",
                        "end-ip": "2001:db8:30::3",
                    },
                ]
            ),
            ("firewall/addrgrp6", 0): page([]),
            ("firewall.service/custom", 0): page(
                [
                    {"name": "ALL", "protocol": "IP", "protocol-number": 0},
                    {
                        "name": "Web",
                        "protocol": "TCP/UDP/SCTP",
                        "tcp-portrange": "80 81:1-65535 443",
                        "udp-portrange": "443 500-501",
                    },
                ]
            ),
            ("firewall.service/group", 0): page([]),
        }

    def request(self, method, path, headers=None, body=None):
        self.requests.append((method, path, headers, body))
        assert method == "GET"
        assert body is None
        assert headers == {
            "Authorization": f"Bearer {self.secret}",
            "Accept": "application/json",
        }
        url = urlsplit(path)
        assert not url.netloc and not url.scheme
        assert url.path.startswith("/api/v2/cmdb/")
        query = parse_qs(url.query)
        assert query == {"start": query["start"], "count": ["200"], "vdom": [self.vdom]}
        reply = self.answers[
            (url.path.removeprefix("/api/v2/cmdb/"), int(query["start"][0]))
        ]
        return json.dumps({"vdom": self.vdom, **reply}).encode()


class FortiGateTests(unittest.TestCase):
    def setUp(self):
        self.client = FixtureClient()

    def test_paginated_policies_keep_server_order_and_follow_vdom(self):
        self.client.vdom = "customer-2"
        answers = self.client.answers
        answers["firewall/policy", 0] = page(
            [policy(25, action="deny", **{"match-vip": "enable"})],
            size=2,
            next_idx=1,
        )
        answers["firewall/policy", 1] = page(
            [policy(3, status="disable", logtraffic="utm")], size=2
        )
        rules = fetch(self.client, {"vdom": "customer-2"})
        self.assertEqual(
            [(r["id"], r["action"], r["enabled"], r["log"]) for r in rules],
            [("25", "deny", True, True), ("3", "allow", False, False)],
        )
        self.assertEqual(
            [r["origin"] for r in rules],
            [
                {"vendor": "FortiGate", "number": "25"},
                {"vendor": "FortiGate", "number": "3"},
            ],
        )
        self.assertTrue(all(r["src"] == r["dst"] == "any" for r in rules))
        self.assertFalse(
            any("address6" in path for _, path, _, _ in self.client.requests)
        )

    def test_expand_ipv4_and_ipv6_groups_and_service_ranges(self):
        answers = self.client.answers
        answers["firewall/policy", 0] = page(
            [
                policy(
                    18,
                    name="Accès Web",
                    srcaddr=refs("local"),
                    dstaddr6=refs("v6net"),
                    srcaddr6=refs("localv6"),
                    service=refs("Web-g"),
                ),
                policy(
                    1,
                    srcaddr=[],
                    dstaddr=[],
                    srcaddr6=refs("all"),
                    dstaddr6=refs("all"),
                ),
            ]
        )
        answers["firewall/addrgrp", 0] = page(
            [
                {"name": "local", "member": refs("nested")},
                {"name": "nested", "member": refs("v4range")},
            ]
        )
        answers["firewall/addrgrp6", 0] = page(
            [{"name": "localv6", "member": refs("v6range")}]
        )
        answers["firewall.service/group", 0] = page(
            [{"name": "Web-g", "member": refs("Web")}]
        )
        rules = fetch(self.client, {})
        self.assertEqual(
            [r["id"] for r in rules], [*(f"18:{i}" for i in range(1, 13)), "1"]
        )
        self.assertEqual(
            [r["origin"] for r in rules[:-1]],
            [{"vendor": "FortiGate", "number": "18", "ref": "Accès Web"}] * 12,
        )
        self.assertEqual(
            {(r["src"], r["dst"]) for r in rules[:-1]},
            {
                ("192.0.2.3/32", "any"),
                ("192.0.2.4/31", "any"),
                ("2001:db8:30::2/127", "2001:db8:20::/64"),
            },
        )
        self.assertEqual(
            {(r["proto"], r["port"]) for r in rules[:-1]},
            {("tcp", "80-81"), ("tcp", "443"), ("udp", "443"), ("udp", "500-501")},
        )
        self.assertEqual((rules[-1]["src"], rules[-1]["dst"]), ("any6", "any6"))

    def test_scope_named_interfaces_and_require_complete_scope(self):
        self.client.answers["firewall/policy", 0] = page(
            [
                policy(1, srcintf=refs("guest"), schedule="outside-scope"),
                policy(8, srcintf=refs("trusted"), dstintf=refs("wan1", "wan2")),
                policy(2, action="deny", dstintf=refs("wan2")),
            ]
        )
        with self.assertRaisesRegex(ValueError, "chemin explicite"):
            fetch(self.client, {})
        with self.assertRaisesRegex(ValueError, "deux listes"):
            fetch(self.client, {"src_interfaces": ["trusted"]})
        rules = fetch(
            self.client, {"src_interfaces": ["trusted"], "dst_interfaces": ["wan2"]}
        )
        self.assertEqual([r["id"] for r in rules], ["8", "2"])

    def test_fails_closed_for_nonrepresentable_policy_fields(self):
        for extra in (
            {"srcaddr": refs("unsupported")},
            {"dstaddr": refs("unknown-vip")},
            {"dstaddr6": refs("all")},
            {"service-negate": "enable"},
            {"internet-service6-src": "enable"},
            {"schedule": "office"},
            {"users": refs("alice")},
            {"nat64": "enable"},
            {"utm-status": "enable"},
        ):
            with self.subTest(extra=extra):
                self.client.answers["firewall/policy", 0] = page([policy(7, **extra)])
                with self.assertRaisesRegex(ValueError, "politique 7"):
                    fetch(self.client, {})

    def test_refuses_source_ports_and_group_cycles(self):
        self.client.answers["firewall/policy", 0] = page(
            [policy(7, service=refs("Web"))]
        )
        self.client.answers["firewall.service/custom", 0] = page(
            [
                {
                    "name": "Web",
                    "protocol": "TCP/UDP/SCTP",
                    "tcp-portrange": "443:40000-40100",
                },
            ]
        )
        with self.assertRaisesRegex(ValueError, "port source"):
            fetch(self.client, {})
        self.client.answers["firewall/policy", 0] = page(
            [policy(7, srcaddr=refs("cycle"))]
        )
        self.client.answers["firewall/addrgrp", 0] = page(
            [
                {"name": "cycle", "member": refs("cycle")},
            ]
        )
        self.client.answers["firewall.service/custom", 0] = page(
            [
                {"name": "ALL", "protocol": "IP", "protocol-number": 0},
            ]
        )
        self.client.answers["firewall/policy", 0] = page(
            [policy(7, srcaddr=refs("cycle"))]
        )
        with self.assertRaisesRegex(ValueError, "cycle"):
            fetch(self.client, {})

    def test_bad_cursor_duplicate_and_revision_change_fail(self):
        path = "firewall/policy"
        self.client.answers[path, 0] = page([policy(7)], limit_reached=True, next_idx=7)
        with self.assertRaisesRegex(ValueError, "curseur"):
            fetch(self.client, {})
        self.client.answers[path, 0] = page([policy(7)], limit_reached=True, next_idx=1)
        self.client.answers[path, 1] = page([policy(7)])
        with self.assertRaisesRegex(ValueError, "dupliquée"):
            fetch(self.client, {})
        self.client.answers[path, 1] = page([policy(8)], revision="changed")
        with self.assertRaisesRegex(ValueError, "révision modifiée"):
            fetch(self.client, {})

    def test_rejects_response_from_wrong_vdom_or_api_error(self):
        self.client.answers["firewall/policy", 0] = page([], vdom="wrong")
        with self.assertRaisesRegex(ValueError, "enveloppe"):
            fetch(self.client, {})
        self.client.answers["firewall/policy", 0] = page([], status="error")
        with self.assertRaisesRegex(ValueError, "enveloppe"):
            fetch(self.client, {})

    def test_empty_policy_table_needs_no_objects(self):
        self.client.answers["firewall/policy", 0] = page([])
        self.assertEqual(fetch(self.client, {}), [])
        self.assertEqual(len(self.client.requests), 1)


if __name__ == "__main__":
    unittest.main()
