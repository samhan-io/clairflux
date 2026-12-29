# SPDX-License-Identifier: GPL-3.0-only
"""Réponses synthétiques Meraki MX, sans accès réseau."""

import json
import unittest
from unittest.mock import Mock

import engine
from connectors import meraki


class MX(unittest.TestCase):
    def setUp(self):
        self.client = Mock(device="MX", secret="test-key")
        self.opts = {"network_id": "L_123"}
        self.rule = {
            "policy": "deny",
            "protocol": "tcp",
            "srcPort": "Any",
            "srcCidr": "Any",
            "destPort": "80,443",
            "destCidr": "192.0.2.0/24, 2001:db8::/64",
            "syslogEnabled": True,
        }

    def read(self, *rules):
        self.client.request.return_value = json.dumps({"rules": rules}).encode()
        return engine.normalize(meraki.fetch(self.client, self.opts))

    def test_read(self):
        rows = self.read(self.rule, dict(self.rule, policy="allow"))
        self.client.request.assert_called_once_with(
            "GET",
            "/api/v1/networks/L_123/appliance/firewall/l3FirewallRules",
            headers={"X-Cisco-Meraki-API-Key": "test-key"},
        )
        self.assertEqual(len(rows), 10)
        self.assertTrue(all(row["log"] for row in rows[:8]))
        for src, dst in [
            ("198.51.100.1", "192.0.2.1"),
            ("2001:db8:1::1", "2001:db8::1"),
        ]:
            for port, action in [(80, "deny"), (443, "deny"), (22, "allow")]:
                self.assertEqual(
                    engine.simulate(rows, "MX", src, dst, "tcp", port)["action"], action
                )

    def test_default(self):
        rows = self.read()
        self.assertEqual(
            [(r["src"], r["dst"], r["action"]) for r in rows],
            [("any", "any", "allow"), ("any6", "any6", "allow")],
        )

    def test_range(self):
        rows = self.read(
            dict(
                self.rule,
                protocol="udp",
                destPort="50-60",
                srcCidr="198.51.100.7",
                destCidr="Any",
            )
        )
        self.assertEqual(len(rows), 3)
        self.assertEqual(
            (rows[0]["src"], rows[0]["port"]), ("198.51.100.7/32", "50-60")
        )

    def test_reject(self):
        for changes in [
            {"protocol": "icmp"},
            {"protocol": "any"},
            {"policy": "drop"},
            {"srcPort": "443"},
            {"srcCidr": "example.org"},
            {"destCidr": "OBJ(1)"},
            {"destCidr": "192.0.2.1/24"},
            {"destPort": "80-90,443"},
            {"destPort": "0"},
            {"syslogEnabled": 1},
            {"other": True},
            {"srcCidr": "::1", "destCidr": "192.0.2.1"},
        ]:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.read(self.rule, dict(self.rule, **changes))

    def test_limit(self):
        with self.assertRaises(ValueError):
            self.read(dict(self.rule, destPort=",".join(map(str, range(1, 501)))))

    def test_invalid_document(self):
        for raw in [
            b'{"rules":[],"rules":[]}',
            b'{"rules":null}',
            b'{"rules":[],"next":"more"}',
        ]:
            self.client.request.return_value = raw
            with self.assertRaises(ValueError):
                meraki.fetch(self.client, self.opts)

    def test_options(self):
        for options in [{"network_id": "../other"}, dict(self.opts, token="bad"), {}]:
            with self.assertRaises(ValueError):
                meraki.fetch(self.client, options)
        self.client.request.assert_not_called()
