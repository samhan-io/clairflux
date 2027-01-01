# SPDX-License-Identifier: GPL-3.0-only
"""Variantes SERVERD reconnues, ordre exact et refus des lignes non normalisées."""

import unittest

from connectors.stormshield import fetch
from test_api_stormshield import RULE, Session, policy


class SNSVariants(unittest.TestCase):
    def test_order_and_supported_log_levels(self):
        rows = [
            RULE.replace("state=on", "state=off").replace(
                "loglevel=log", "loglevel=none"
            ),
            RULE.replace("action=pass", "action=block")
            .replace("dstport=443", "dstport=any")
            .replace("loglevel=log", "loglevel=minor"),
            RULE.replace("ipproto=TCP", "ipproto=UDP").replace(
                "loglevel=log", "loglevel=major"
            ),
            RULE.replace("dstport=443 ", "").replace("loglevel=log", "loglevel=none"),
        ]
        parsed = fetch(Session(policy(*rows)), {})
        self.assertEqual(
            [
                (r["id"], r["action"], r["enabled"], r["proto"], r["port"], r["log"])
                for r in parsed
            ],
            [
                ("10-1", "allow", False, "tcp", "443", False),
                ("10-2", "deny", True, "tcp", "any", True),
                ("10-3", "allow", True, "udp", "443", True),
                ("10-4", "allow", True, "tcp", "any", False),
            ],
        )

    def test_any_defaults_to_one_requested_family(self):
        for family, expected in (("ipv4", "any"), ("ipv6", "any6")):
            row = fetch(Session(policy(RULE)), {"family": family})[0]
            self.assertEqual((row["src"], row["dst"]), (expected, expected))

    def test_unknown_line_element_is_rejected(self):
        xml = (
            policy(RULE).replace(b"<line>", b"<entry>").replace(b"</line>", b"</entry>")
        )
        with self.assertRaises(ValueError):
            fetch(Session(xml), {})

    def test_line_attributes_are_rejected(self):
        xml = policy(RULE).replace(b"<line>", b'<line extra="ignored">')
        with self.assertRaises(ValueError):
            fetch(Session(xml), {})


if __name__ == "__main__":
    unittest.main()
