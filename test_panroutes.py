# SPDX-License-Identifier: GPL-3.0-only
"""Réponses PAN-OS synthétiques, sans accès réseau."""

import unittest
from datetime import datetime
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

from connectors import panroutes


def entry(flags="AS", prefix="0.0.0.0/0", hop="192.0.2.1"):
    return f"<entry><virtual-router>default</virtual-router><destination>{prefix}</destination><nexthop>{hop}</nexthop><flags>{flags}</flags><metric/><interface/><age>0</age></entry>"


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
