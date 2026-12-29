# SPDX-License-Identifier: GPL-3.0-only
"""Tests sur données synthétiques, sans accès à un équipement."""

import unittest
from pathlib import Path

from vendors import PARSERS, parse

DATA = {
    f.stem: f.read_text(encoding="utf-8-sig")
    for f in Path(__file__).with_name("fixtures").joinpath("vendors").glob("*")
}


class VendorTests(unittest.TestCase):
    def test_examples(self):
        self.assertEqual(set(DATA), set(PARSERS))
        for kind, body in DATA.items():
            for row in parse(kind, body, "lab"):
                self.assertEqual(row["device"], "lab")
                self.assertEqual(row["owner"], "")

    def test_fortigate(self):
        first, last = parse("fortigate", DATA["fortigate"], "lab")
        self.assertEqual((first["id"], last["id"]), ("20", "5"))
        self.assertEqual(
            (first["src"], first["port"], first["proto"]),
            ("192.0.2.0/24", "8443", "tcp"),
        )
        self.assertEqual((first["action"], last["action"]), ("allow", "deny"))
        self.assertFalse(last["log"])

    def test_checkpoint(self):
        (row,) = parse("checkpoint", DATA["checkpoint"], "lab")
        self.assertEqual(
            (row["src"], row["action"], row["log"]), ("192.0.2.2/32", "deny", True)
        )

    def test_panos(self):
        (row,) = parse("panos", DATA["panos"], "lab")
        self.assertEqual(
            (row["src"], row["enabled"], row["log"]), ("192.0.2.1/32", True, True)
        )

    def test_stormshield(self):
        a, b = parse("stormshield", DATA["stormshield"], "lab")
        self.assertEqual(
            (a["proto"], a["enabled"], b["proto"], b["log"]),
            ("tcp", False, "udp", True),
        )

    def test_invalid(self):
        for kind, old, new in [
            ("fortigate", "action deny", "action deny\nset nat enable"),
            ("fortigate", "action deny", "action deny\nset action accept"),
            ("fortigate", "8443", "8443:8888"),
            ("fortigate", "8443", "70000"),
            ("fortigate", "192.0.2.0", "192.0.2.5"),
            ("fortigate", 'service "ALL"', 'service "private-object"'),
            ("checkpoint", '"total": 1', '"total": 2'),
            ("checkpoint", '"total": 1', '"total": 1, "total": 1'),
            ("checkpoint", '"source-negate": false', '"source-negate": true'),
            ("checkpoint", '"access-rule"', '"access-section"'),
            ("checkpoint", '"host"', '"group"'),
            ("panos", "<rules>", '<!DOCTYPE rules [<!ENTITY x "test">]><rules>'),
            ("panos", "</entry>", "<schedule>night</schedule></entry>"),
            ("panos", "<to>", "<to><member>private-object</member>"),
            ("panos", "<service><member>any", "<service><member>application-default"),
            ("panos", "192.0.2.1", "2001:db8::1"),
            ("panos", "log-end>yes", "log-end>other"),
            ("stormshield", "ipproto=UDP", "ipproto=UDP position=1"),
            ("stormshield", "ipproto=UDP", "ipproto=UDP dstport=https"),
            ("stormshield", "state=on", "state=on index=4"),
        ]:
            with self.subTest(kind=kind, mutation=new):
                self.assertIn(old, DATA[kind])
                with self.assertRaises(ValueError) as err:
                    parse(kind, DATA[kind].replace(old, new), "lab")
                self.assertNotIn("private-object", str(err.exception))

    def test_invalid_inputs(self):
        for kind in PARSERS:
            for body in ("", " ", "[]", "x" * 2_000_001, DATA[kind].strip()[:-1]):
                with (
                    self.subTest(kind=kind, size=len(body)),
                    self.assertRaises(ValueError),
                ):
                    parse(kind, body, "lab")
            with self.assertRaises(ValueError):
                parse(kind, DATA[kind], "")
        with self.assertRaises(ValueError):
            parse("other", "x", "lab")
