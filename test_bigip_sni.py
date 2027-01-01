# SPDX-License-Identifier: GPL-3.0-only
"""Sélection locale sur réponses iControl synthétiques, sans requête réseau."""

import unittest

from connectors import bigip_tls
from test_bigip_tls import Fixture


class GenericSNI(unittest.TestCase):
    def setUp(self):
        self.client = Fixture()
        rows = self.client.rows
        self.profiles = rows["ltm/profile/client-ssl"]["items"]
        self.profiles[0]["serverName"] = "*.Vip.Test"
        self.other = {
            "fullPath": "/Common/other",
            "serverName": "other.test",
            "sniDefault": True,
            "sniRequire": False,
        }
        self.profiles.append(self.other)
        rows["ltm/virtual/~Common~web/profiles"]["items"].append(
            {"fullPath": self.other["fullPath"], "context": "clientside"}
        )

    def front(self, name):
        return bigip_tls.fetch(self.client, "/Common/web", name)[0]["client"]

    def test_one_label_in_any_order(self):
        for _ in range(2):
            leg = self.front("app.vip.test")
            self.assertEqual(leg["profile"], "/Common/front")
            self.assertEqual(leg["cert"], "/Common/site.crt")
            self.assertEqual(leg["sni"], "app.vip.test")
            self.assertEqual(self.front("other.test")["profile"], "/Common/other")
            self.profiles.reverse()

    def test_no_default_or_inferred_identity(self):
        for name in (
            "",
            "vip.test",
            "a.b.vip.test",
            ".vip.test",
            "x-.vip.test",
            "a" * 64 + ".vip.test",
            "app.vip.test.",
            "else.test",
        ):
            with self.subTest(name=name):
                leg = self.front(name)
                self.assertEqual(
                    (leg["profile"], leg["cert"], leg["expires_at"]), ("", "", "")
                )
        self.profiles.pop()
        self.assertEqual(self.front("else.test")["profile"], "")

    def test_overlap_or_unknown_pattern(self):
        for pattern in (
            "app.vip.test",
            "*.vip.test",
            "a*.vip.test",
            "*.*.test",
            "*",
            None,
        ):
            with self.subTest(pattern=pattern):
                self.other["serverName"] = pattern
                self.assertEqual(self.front("app.vip.test")["profile"], "")

    def test_multiple_certificates_stay_unknown(self):
        self.profiles[0]["certKeyChain"].append({"cert": "/Common/alternative.crt"})
        leg = self.front("app.vip.test")
        self.assertEqual(leg["profile"], "/Common/front")
        self.assertEqual((leg["cert"], leg["expires_at"]), ("", ""))
