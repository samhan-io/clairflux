# SPDX-License-Identifier: GPL-3.0-only
"""ACL synthétique IOS XE et vérification de la première correspondance."""

import json
import unittest
from unittest.mock import Mock

import engine
from connectors import ios


class IOS(unittest.TestCase):
    def setUp(self):
        self.client = Mock(device="EDGE", secret="p", username="u")
        self.ace = {
            "action": "permit",
            "protocol": "tcp",
            "ipv4-address": "192.0.2.0",
            "mask": "0.0.0.255",
            "dst-host-address": "198.51.100.1",
            "dst-eq": 443,
            "log": [None],
        }

    def read(self, ace, seq="2"):
        items = [
            {
                "sequence": "10",
                "ace-rule": {
                    "action": "deny",
                    "protocol": "ip",
                    "any": [None],
                    "dst-any": [None],
                },
            },
            {"sequence": "1", "remark": "test"},
            {"sequence": seq, "ace-rule": ace},
        ]
        self.client.request.return_value = json.dumps(
            {
                "Cisco-IOS-XE-acl:extended": [
                    {"name": "EDGE_IN", "access-list-seq-rule": items}
                ]
            }
        ).encode()
        return ios.fetch(self.client, {"acl": "EDGE_IN"})

    def test_read(self):
        rows = self.read(self.ace)
        self.client.request.assert_called_once_with(
            "GET",
            "/restconf/data/Cisco-IOS-XE-native:native/ip/access-list/Cisco-IOS-XE-acl:extended=EDGE_IN",
            headers={
                "Accept": "application/yang-data+json",
                "Authorization": "Basic dTpw",
            },
        )
        self.assertTrue(rows[0]["log"])
        for port, seq in [(443, "2"), (80, "10")]:
            result = engine.simulate(
                rows, "EDGE", "192.0.2.3", "198.51.100.1", "tcp", port
            )
            self.assertEqual(result["id"], "EDGE_IN:" + seq)

    def test_range(self):
        del self.ace["dst-eq"]
        self.ace.update({"dst-range1": 80, "dst-range2": 90})
        self.assertEqual(self.read(self.ace)[0]["port"], "80-90")

    def test_reject(self):
        for key, value in [
            ("mask", "0.0.1.1"),
            ("log", True),
            ("src-eq", 80),
            ("protocol", "ip"),
            ("dst-eq", True),
            ("dst-eq", "https"),
            ("any", [None]),
            ("established", [None]),
        ]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.read({**self.ace, key: value})
        for seq in ["1", "10", "0", True, "2147483648"]:
            with self.assertRaises(ValueError):
                self.read(self.ace, seq)

    def test_options(self):
        with self.assertRaises(ValueError):
            ios.fetch(self.client, {"acl": "../x"})
        self.client.request.assert_not_called()
