# SPDX-License-Identifier: GPL-3.0-only
"""Vérifier la collecte HTTPS en lecture sur des réponses synthétiques."""

import json
import unittest
from datetime import datetime
from urllib.parse import parse_qs, urlsplit

from connectors import sessions


class Fixture:
    device = "FG-TEST"
    secret = "sample"

    def __init__(self, response):
        self.response = response
        self.calls = []

    def request(self, method, uri, *, headers):
        self.calls.append((method, urlsplit(uri), headers))
        return self.response


FLOW = {
    "src": "2001:db8::1",
    "dst": "2001:db8::9",
    "proto": "tcp",
    "port": 443,
    "src_port": 43210,
}


class SessionTests(unittest.TestCase):
    def test_fortigate_vdom_and_exact_flow(self):
        row = {
            "session_id": 47,
            "src": "2001:0db8::1",
            "dst": "2001:db8::9",
            "proto": 6,
            "sport": 43210,
            "dport": 443,
            "vdom": "LAN",
        }
        client = Fixture(
            json.dumps(
                {
                    "status": "success",
                    "vdom": "LAN",
                    "results": [
                        row,
                        row,
                        dict(row, session_id=48, sport=43211),
                        dict(row, session_id=49, vdom="DMZ"),
                        dict(row, session_id=50, proto=17),
                    ],
                }
            )
        )
        (observation,) = sessions.fetch(
            client, "fortigate", {"vdom": "LAN", "flow": FLOW}
        )
        self.assertEqual(observation["flow"], FLOW)
        self.assertEqual(observation["ref"], "47")
        self.assertEqual(observation["device"], "FG-TEST")
        self.assertEqual(observation["kind"], "session")
        self.assertEqual(
            datetime.fromisoformat(observation["observed_at"])
            .utcoffset()
            .total_seconds(),
            0,
        )
        method, url, headers = client.calls[0]
        self.assertEqual(method, "GET")
        self.assertEqual(url.path, "/api/v2/monitor/firewall/session")
        self.assertEqual(parse_qs(url.query), {"vdom": ["LAN"]})
        self.assertEqual(headers["Authorization"], "Bearer sample")

    def test_panos_structured_active_flow_and_forwarding_target(self):
        xml = """<response status="success"><result><entry>
          <idx>4242</idx><source>2001:db8::1</source><dst>2001:db8::9</dst>
          <state>ACTIVE</state><sport>43210</sport><dport>443</dport><proto>6</proto>
          <vsys-name>vsys2</vsys-name>
        </entry></result></response>"""
        client = Fixture(xml)
        (observation,) = sessions.fetch(
            client, "panos", {"vsys": "vsys2", "target": "01234", "flow": FLOW}
        )
        self.assertEqual(observation["ref"], "4242")
        method, url, headers = client.calls[0]
        self.assertEqual(
            (method, url.path, headers), ("GET", "/api/", {"X-PAN-KEY": "sample"})
        )
        query = parse_qs(url.query)
        self.assertEqual(query["target"], ["01234"])
        self.assertEqual(query["type"], ["op"])
        for pair in (
            "<source>2001:db8::1</source>",
            "<destination>2001:db8::9</destination>",
            "<source-port>43210</source-port>",
            "<destination-port>443</destination-port>",
            "<protocol>6</protocol>",
            "<state>active</state>",
            "<vsys-name>vsys2</vsys-name>",
            "<type>flow</type>",
        ):
            self.assertIn(pair, query["cmd"][0])
        client.response = xml.replace("<sport>43210</sport>", "")
        with self.assertRaisesRegex(ValueError, "Session PAN-OS incomplète"):
            sessions.fetch(client, "panos", {"vsys": "vsys2", "flow": FLOW})
        client.response = xml.replace("<sport>43210", "<sport>43211")
        with self.assertRaisesRegex(ValueError, "Filtre PAN-OS incohérent"):
            sessions.fetch(client, "panos", {"vsys": "vsys2", "flow": FLOW})

    def test_empty_and_invalid_input(self):
        client = Fixture('<response status="success"><result/></response>')
        self.assertEqual(sessions.fetch(client, "panos", {"flow": FLOW}), [])
        client.response = '{"status":"success","results":[],"vdom":"root"}'
        self.assertEqual(sessions.fetch(client, "fortigate", {"flow": FLOW}), [])
        with self.assertRaisesRegex(ValueError, "VDOM différent"):
            sessions.fetch(client, "fortigate", {"flow": FLOW, "vdom": "dmz"})
        for changes in ({"src_port": 0}, {"src": "::1</cmd>"}, {"dst": "192.0.2.1"}):
            with self.subTest(changes=changes):
                client.calls.clear()
                with self.assertRaises(ValueError):
                    sessions.fetch(client, "panos", {"flow": dict(FLOW, **changes)})
                self.assertEqual(client.calls, [])
        client.response = (
            '<!DOCTYPE response><response status="success"><result/></response>'
        )
        with self.assertRaisesRegex(ValueError, "XML de sessions invalide"):
            sessions.fetch(client, "panos", {"flow": FLOW})
