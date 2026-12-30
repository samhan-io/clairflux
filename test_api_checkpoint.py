# SPDX-License-Identifier: GPL-3.0-only
"""Réponses synthétiques, sans accès réseau."""

import json
import unittest

from connectors.checkpoint import fetch


def page(n=1, total=1):
    rule = {
        "type": "access-rule",
        "uid": f"r{n}",
        "rule-number": n,
        "source": ["h"],
        "destination": ["a"],
        "service": ["s"],
        "source-negate": False,
        "destination-negate": False,
        "service-negate": False,
        "action": "x",
        "track": {"type": "l"},
        "enabled": True,
        "time": ["a"],
        "vpn": ["a"],
        "install-on": ["t"],
    }
    objects = [
        {"uid": "a", "name": "Any", "type": "CpmiAnyObject"},
        {
            "uid": "h",
            "type": "host",
            "ipv4-address": "192.0.2.1",
            "ipv6-address": "2001:db8::1",
        },
        {"uid": "s", "type": "service-tcp", "port": "443"},
        {"uid": "x", "type": "RulebaseAction", "name": "Accept"},
        {"uid": "l", "type": "Track", "name": "Log"},
        {"uid": "t", "type": "Global", "name": "Policy Targets"},
    ]
    return {
        "uid": "layer",
        "name": "Network",
        "from": n,
        "to": n,
        "total": total,
        "rulebase": [rule],
        "objects-dictionary": objects,
    }


class Client:
    device = "test"
    secret = "synthetic"

    def __init__(self, *pages):
        self.calls = []
        self.pages = iter([{"sid": "test-session"}, *pages, {"message": "OK"}])

    def request(self, method, path, headers=None, body=None):
        self.calls.append((method, path, headers, json.loads(body)))
        response = next(self.pages)
        if isinstance(response, Exception):
            raise response
        return json.dumps(response).encode()


class CheckPointTests(unittest.TestCase):
    def test_pagination(self):
        second = page(2, 2)
        second["rulebase"] = [
            {"type": "access-section", "rulebase": second["rulebase"]}
        ]
        second["objects-dictionary"][3].update(uid="drop", name="Drop")
        second["rulebase"][0]["rulebase"][0].update(action="drop", name="Refus")
        client = Client(page(1, 2), second)
        rows = fetch(client, {"layer": "Network", "page_size": 1, "domain": "Lab"})
        self.assertEqual([r["action"] for r in rows], ["allow", "deny"])
        self.assertEqual(
            [r["origin"] for r in rows],
            [
                {"vendor": "Check Point", "number": "1", "ref": "r1"},
                {"vendor": "Check Point", "number": "2", "ref": "r2"},
            ],
        )
        self.assertEqual(rows[0]["src"], "192.0.2.1/32")
        self.assertEqual(rows[0]["port"], "443")
        self.assertEqual(
            [c[:2] for c in client.calls],
            [
                ("POST", "/web_api/" + cmd)
                for cmd in (
                    "login",
                    "show-access-rulebase",
                    "show-access-rulebase",
                    "logout",
                )
            ],
        )
        self.assertEqual(
            client.calls[0][3],
            {"api-key": client.secret, "read-only": True, "domain": "Lab"},
        )
        for call in client.calls[1:]:
            self.assertEqual(call[2]["X-chkp-sid"], "test-session")
        self.assertEqual([call[3]["offset"] for call in client.calls[1:3]], [0, 1])

    def test_ipv6(self):
        p = page()
        p["objects-dictionary"].append(
            {
                "type": "network",
                "uid": "net",
                "subnet6": "2001:db8:1::",
                "mask-length6": 64,
            }
        )
        p["rulebase"][0]["source"] = ["h", "net"]
        rows = fetch(Client(p), {"layer": "Network", "family": "ipv6"})
        self.assertEqual(
            [r["src"] for r in rows], ["2001:db8::1/128", "2001:db8:1::/64"]
        )
        self.assertEqual(rows[0]["dst"], "any6")

    def test_groups_and_ranges(self):
        p = page()
        p["objects-dictionary"].extend(
            [
                {
                    "type": "address-range",
                    "uid": "r",
                    "ipv4-address-first": "192.0.2.4",
                    "ipv4-address-last": "192.0.2.6",
                },
                {"type": "group", "uid": "g", "members": ["r", "h"]},
                {"type": "service-udp", "uid": "u", "port": "53-54"},
                {"type": "service-group", "uid": "sg", "members": [{"uid": "u"}, "s"]},
            ]
        )
        p["rulebase"][0].update(source=["g"], service=["sg"])
        rows = fetch(Client(p), {"layer": "Network"})
        self.assertEqual(len(rows), 6)
        self.assertEqual(rows[0]["src"], "192.0.2.4/31")
        self.assertEqual(rows[0]["proto"], "udp")
        self.assertEqual(rows[-1]["id"], "r1#6")
        self.assertEqual(
            [r["origin"] for r in rows],
            [{"vendor": "Check Point", "number": "1", "ref": "r1"}] * 6,
        )

    def test_reject(self):
        for change in (
            {"source-negate": True},
            {"inline-layer": "bad"},
            {"service": ["missing"]},
            {"vpn": ["h"]},
            {"rule-number": 2},
        ):
            with self.subTest(change=change):
                p = page()
                p["rulebase"][0].update(change)
                client = Client(p)
                with self.assertRaises(ValueError):
                    fetch(client, {"layer": "Network"})
                self.assertEqual(client.calls[-1][1], "/web_api/logout")

    def test_invalid_objects(self):
        for change in (
            {"type": "service-group", "members": ["s"]},
            {"source-port": "123"},
            {"match-by-protocol-signature": True},
            {"port": "65536"},
        ):
            p = page()
            p["objects-dictionary"][2].update(change)
            with self.assertRaises(ValueError):
                fetch(Client(p), {"layer": "Network"})

    def test_session(self):
        client = Client(TimeoutError())
        with self.assertRaises(TimeoutError):
            fetch(client, {"layer": "Network"})
        self.assertEqual(client.calls[-1][1], "/web_api/logout")
        client = Client()
        with self.assertRaises(ValueError):
            fetch(client, {"layer": "Network", "page_size": False})
        self.assertFalse(client.calls)

    def test_pagination_reject(self):
        for change in ({"from": 1}, {"uid": "different"}, {"total": 3}):
            p = page(2, 2)
            p.update(change)
            with self.assertRaises(ValueError):
                fetch(Client(page(1, 2), p), {"layer": "Network"})
