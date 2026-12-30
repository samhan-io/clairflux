# SPDX-License-Identifier: GPL-3.0-only
"""Réponses synthétiques SERVERD, aucun accès réseau."""

import unittest
from urllib.parse import parse_qs, urlsplit

from connectors.stormshield import fetch

RULE = 'state=on action=pass srctarget=Any dsttarget=Any ipproto=TCP dstport=443 loglevel=log comment="Test DNS"'


def reply(fmt, contents):
    return (
        f'<nws code="100"><serverd ret="101"><data format="{fmt}">{contents}</data></serverd><serverd ret="100"/></nws>'
    ).encode()


def slot(number="10"):
    return reply(
        "section",
        f'<section title="Global"><key name="active" value="{number}"/><key name="sync" value="1"/></section>',
    )


def policy(*rules):
    return reply(
        "list",
        '<section title="Filter">'
        + "".join(f"<line>{rule}</line>" for rule in rules)
        + "</section>",
    )


class Session:
    username = "reader"
    secret = "synthetic"
    device = "sns"

    def __init__(self, data, number="10"):
        self.calls = []
        self.responses = iter(
            [
                b'<nws msg="AUTH_SUCCESS"/>',
                b'<nws code="100"><sessionid>a+b</sessionid></nws>',
                slot(),
                data,
                slot(number),
            ]
        )

    def request(self, method, path, headers=None, body=None):
        self.calls.append((method, path, body))
        if path.startswith("/api/auth/logout"):
            return b""
        return next(self.responses)


class TestSNS(unittest.TestCase):
    def test_protocol(self):
        session = Session(
            policy(
                RULE.replace("comment=", "rulename=FW-HTTPS comment="),
                RULE.replace("action=pass", "action=block")
                .replace("state=on", "state=off")
                .replace("comment=", "rulename=FW-DENY comment="),
            )
        )
        rules = fetch(session, {})
        self.assertEqual(
            [(r["id"], r["action"], r["enabled"]) for r in rules],
            [("10-1", "allow", True), ("10-2", "deny", False)],
        )
        self.assertEqual(
            [r["origin"] for r in rules],
            [
                {"vendor": "Stormshield", "ref": "FW-HTTPS"},
                {"vendor": "Stormshield", "ref": "FW-DENY"},
            ],
        )
        self.assertEqual(
            [x[0] for x in session.calls], ["POST", "POST", "GET", "GET", "GET", "GET"]
        )
        self.assertEqual(
            [urlsplit(x[1]).path for x in session.calls[:2]],
            ["/auth/admin.html", "/api/auth/login"],
        )
        self.assertEqual(parse_qs(session.calls[0][2])[b"uid"], [b"cmVhZGVy"])
        self.assertEqual(
            [parse_qs(urlsplit(x[1]).query)["cmd"][0] for x in session.calls[2:-1]],
            [
                "CONFIG SLOT LIST type=filter global=0",
                "CONFIG FILTER EXPLICIT index=10 type=filter output=plain global=0 useclone=0",
                "CONFIG SLOT LIST type=filter global=0",
            ],
        )
        self.assertEqual(session.calls[-1][1], "/api/auth/logout?sessionid=a%2Bb")

    def test_objects(self):
        data = policy(
            RULE.replace("srctarget=Any", "srctarget=LAN").replace("443", "web")
        )
        rule = fetch(
            Session(data),
            {"networks": {"LAN": "192.0.2.0/24"}, "services": {"web": "443-444"}},
        )[0]
        self.assertEqual((rule["src"], rule["port"]), ("192.0.2.0/24", "443-444"))
        self.assertEqual(rule["origin"], {"vendor": "Stormshield"})

    def test_ipv6(self):
        data = policy(
            RULE.replace("srctarget=Any", "srctarget=2001:db8::/64").replace(
                "dsttarget=Any", "dsttarget=2001:db8:1::1"
            )
        )
        rule = fetch(Session(data), {})[0]
        self.assertEqual(
            (rule["src"], rule["dst"]), ("2001:db8::/64", "2001:db8:1::1/128")
        )

    def test_reject_and_logout(self):
        for data in [
            policy(),
            policy(RULE, RULE + " srcif=out"),
            policy(RULE + " action=block"),
            policy(RULE.replace("443", "unresolved")),
            policy(RULE + " schedule=week"),
            policy(RULE).replace(b'ret="100"', b'ret="200"'),
            b"<!DOCTYPE x><x/>",
            b"bad",
        ]:
            with self.subTest(data=data):
                session = Session(data)
                with self.assertRaises(ValueError):
                    fetch(session, {})
                self.assertIn("logout", session.calls[-1][1])

    def test_slot_changed(self):
        session = Session(policy(RULE), "9")
        with self.assertRaises(ValueError):
            fetch(session, {})
        self.assertIn("logout", session.calls[-1][1])

    def test_slot_injection(self):
        session = Session(policy(RULE))
        session.responses = iter(
            [
                b'<nws msg="AUTH_SUCCESS"/>',
                b'<nws code="100"><sessionid>x</sessionid></nws>',
                slot("1;foo"),
            ]
        )
        with self.assertRaises(ValueError):
            fetch(session, {})
        self.assertEqual(len(session.calls), 4)
        self.assertIn("logout", session.calls[-1][1])
