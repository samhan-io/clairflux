# SPDX-License-Identifier: GPL-3.0-only
"""Contrôles des exemples et des refus atomiques."""

import unittest
from pathlib import Path

from adapters import FIELDS, parse


def sample(name):
    return (Path(__file__).parent / "examples" / name).read_text(encoding="utf-8-sig")


class Imports(unittest.TestCase):
    def test_examples(self):
        for kind, file in (
            ("csv", "rules.csv"),
            ("iptables", "forward.txt"),
            ("asa", "asa.txt"),
        ):
            rows = parse(kind, sample(file), "machine")
            self.assertEqual(list(rows[0]), FIELDS)
            self.assertEqual(rows[0]["device"], "demo" if kind == "csv" else "machine")
            self.assertEqual(rows[0]["dst"], "198.51.100.8/32")
            self.assertEqual(rows[-1]["action"], "deny")
            self.assertIs(rows[0]["enabled"], True)
            self.assertIs(rows[0]["log"], kind != "iptables")
            if kind == "asa":
                self.assertIs(rows[1]["enabled"], False)
                self.assertEqual(rows[1]["port"], "1000-2000")

    def test_iptables(self):
        data = sample("forward.txt")
        rows = parse(
            "iptables", data.replace("DROP", "ACCEPT").replace("443", "443:445"), "d"
        )
        self.assertEqual(rows[-1]["action"], "allow")
        self.assertEqual(rows[0]["port"], "443-445")
        for bad in (
            "-i eth0",
            "! -s 192.0.2.0/24",
            "-m udp",
            "--dport 0",
            "--dport 443:10",
        ):
            with self.assertRaises(ValueError):
                parse("iptables", data.replace("-m tcp --dport 443", bad), "d")
        for bad in (
            data.split("COMMIT")[0],
            data + "COMMIT",
            data.replace("FORWARD", "INPUT"),
        ):
            with self.assertRaises(ValueError):
                parse("iptables", bad, "d")

    def test_asa(self):
        for bad in (
            "ip any any eq 443",
            "tcp host",
            "tcp object x any",
            "udp any any eq dns",
            "ip 192.0.2.0 0.0.0.255 any",
            "ip any any time-range x",
        ):
            with self.assertRaises(ValueError):
                parse("asa", "access-list A extended permit " + bad, "d")
        with self.assertRaises(ValueError):
            parse(
                "asa", sample("asa.txt") + "access-list B extended deny ip any any", "d"
            )

    def test_csv(self):
        data = sample("rules.csv")
        for bad in (
            "",
            data + data.splitlines()[1],
            data.replace("true", "1"),
            data.replace("443", "65536"),
            data.replace("192.0.2.0", "192.0.2.1"),
            data.replace("tcp", "any"),
            data + '"',
        ):
            with self.assertRaises(ValueError):
                parse("csv", bad, "d")
