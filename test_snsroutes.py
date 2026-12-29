# SPDX-License-Identifier: GPL-3.0-only
"""Vérification du protocole SNS avec des réponses synthétiques."""

import unittest
from datetime import UTC, datetime
from urllib.parse import parse_qs, urlsplit
from xml.etree import ElementTree as ET

from connectors.snsroutes import fetch
from test_api_stormshield import Session


def reply(*routes):
    root = ET.Element("nws", code="100")
    begin = ET.SubElement(root, "serverd", ret="101")
    data = ET.SubElement(begin, "data", format="section_line")
    section = ET.SubElement(data, "section", title="StaticRoutes")
    for fields in routes:
        line = ET.SubElement(section, "line")
        for key, value in fields:
            ET.SubElement(line, "key", name=key, value=value)
    ET.SubElement(root, "serverd", ret="100")
    return ET.tostring(root)


def session(data):
    client = Session(data)
    client.responses = iter(
        [
            b'<nws msg="AUTH_SUCCESS"/>',
            b'<nws code="100"><sessionid>a+b</sessionid></nws>',
            data,
        ]
    )
    return client


IPV4 = [
    ("Position", "1"),
    ("Remote", "192.168.100.0/255.255.255.0"),
    ("Interface", "in"),
    ("Gateway", "192.0.2.1"),
    ("State", "1"),
    ("Protected", "1"),
    ("Comment", "test route"),
]


class TestSNSRoutes(unittest.TestCase):
    def test_ipv4_and_read_only_session(self):
        client = session(reply(IPV4, [("Remote", "Inactive"), ("State", "0")]))
        earliest = datetime.now(UTC)
        (route,) = fetch(client, {"gateways": {"192.0.2.1": "lan"}})
        stamp = datetime.fromisoformat(route.pop("observed_at"))
        self.assertGreaterEqual(stamp, earliest)
        self.assertLessEqual(stamp, datetime.now(UTC))
        self.assertEqual(
            route,
            {
                "device": "sns",
                "prefix": "192.168.100.0/24",
                "next_hop": "lan",
                "protocol": "static",
            },
        )
        self.assertEqual(
            [call[0] for call in client.calls], ["POST", "POST", "GET", "GET"]
        )
        command = parse_qs(urlsplit(client.calls[2][1]).query)
        self.assertEqual(command["cmd"], ["CONFIG NETWORK ROUTE SHOW useclone=0"])
        self.assertEqual(client.calls[-1][1], "/api/auth/logout?sessionid=a%2Bb")

    def test_ipv6_objects(self):
        client = session(
            reply(
                [
                    ("Remote", "Service6"),
                    ("Interface", "out"),
                    ("Gateway", "Router6"),
                    ("State", "1"),
                ]
            )
        )
        (route,) = fetch(
            client,
            {
                "family": "ipv6",
                "networks": {"Service6": "2001:db8:2::/64"},
                "gateways": {"2001:DB8::1": "r6"},
                "gateway_objects": {"Router6": "2001:db8::1"},
            },
        )
        self.assertEqual(
            (route["prefix"], route["next_hop"]), ("2001:db8:2::/64", "r6")
        )
        command = parse_qs(urlsplit(client.calls[2][1]).query)
        self.assertEqual(command["cmd"], ["CONFIG NETWORK ROUTE IPV6 SHOW"])

    def test_empty_section(self):
        self.assertEqual(fetch(session(reply()), {"gateways": {}}), [])

    def test_invalid_options_no_request(self):
        client = session(reply())
        with self.assertRaises(ValueError):
            fetch(client, {"gateways": {}, "family": "ipv4 &cmd=other"})
        self.assertEqual(client.calls, [])

    def test_reject_incomplete_or_unrepresentable(self):
        cases = [
            reply(IPV4, IPV4),
            reply(IPV4 + [("Address", "2001:db8::/32")]),
            reply(IPV4 + [("Begin", "192.0.2.4"), ("End", "192.0.2.16")]),
            reply(IPV4 + [("IpsecBypass", "1")]),
            reply(IPV4 + [("GatewayHasLB", "1")]),
            reply(IPV4 + [("Address", "198.51.100.0/24"), ("address", "192.0.2.0/24")]),
            reply(IPV4).replace(b"192.0.2.1", b"unresolved"),
            reply(IPV4).replace(b"192.0.2.1", b"blackhole"),
            reply(IPV4).replace(b"192.0.2.1", b"192.0.2.2"),
            reply(IPV4).replace(b'ret="100"', b'ret="200"'),
            reply(IPV4).replace(b"StaticRoutes", b"Unknown"),
            b"<!DOCTYPE x><x/>",
        ]
        for data in cases:
            with self.subTest(data=data):
                client = session(data)
                with self.assertRaises(ValueError):
                    fetch(client, {"gateways": {"192.0.2.1": "lan"}})
                self.assertIn("logout", client.calls[-1][1])


if __name__ == "__main__":
    unittest.main()
