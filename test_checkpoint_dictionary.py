# SPDX-License-Identifier: GPL-3.0-only
"""Import hors ligne d'une page synthétique Check Point avec dictionnaire."""

import json
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from vendors import parse


def example():
    path = Path(__file__).parent / "examples/checkpoint-dictionary.json"
    return json.loads(path.read_text(encoding="utf-8"))


def load(data):
    return parse("checkpoint", json.dumps(data), "FW-Test")


class DictionaryTests(unittest.TestCase):
    def test_group_order_and_origin(self):
        data = example()
        other = deepcopy(data["rulebase"][0]["rulebase"][0])
        other.update(uid="r2", source=["a"], service=["a"])
        other["rule-number"] = 2
        data.update(total=2, to=2)
        data["rulebase"].append(other)
        with patch("connectors.Client.request") as request:
            rows = load(data)
            request.assert_not_called()
        self.assertEqual(
            [r["id"] for r in rows], ["r1#1", "r1#2", "r1#3", "r1#4", "r2"]
        )
        self.assertEqual(
            [(r["src"], r["proto"], r["port"]) for r in rows[:4]],
            [
                (ip, protocol, port)
                for ip in ("192.0.2.1/32", "192.0.2.2/32")
                for protocol, port in (("udp", "53"), ("tcp", "443"))
            ],
        )
        self.assertEqual(
            rows[3]["origin"], {"vendor": "Check Point", "ref": "r1", "number": "1"}
        )
        self.assertEqual(rows[-1]["origin"]["number"], "2")
        self.assertEqual({r["device"] for r in rows}, {"FW-Test"})

    def test_invalid_references_and_cycles(self):
        for value in (["company"], ["absent"], ["services"], [{"uid": "h"}], []):
            with self.subTest(value=value), self.assertRaises(ValueError):
                data = example()
                data["objects-dictionary"][7]["members"] = value
                load(data)

    def test_mixed_or_incomplete_page(self):
        for edit in (
            lambda d: d.update(total=2),
            lambda d: d["objects-dictionary"].append(d["objects-dictionary"][1]),
            lambda d: d["objects-dictionary"][1].update(
                {"ipv6-address": "2001:db8::1"}
            ),
            lambda d: d["rulebase"][0].update({"inline-layer": "other"}),
            lambda d: d["rulebase"][0]["rulebase"][0].update(source=[{"uid": "h"}]),
            lambda d: d["rulebase"][0]["rulebase"][0].update({"inline-layer": "other"}),
            lambda d: d["rulebase"][0]["rulebase"][0]["track"].update(unknown=True),
        ):
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                data = example()
                edit(data)
                load(data)

    def test_expansion_budget(self):
        with patch("engine.MAX_RULES", 3), self.assertRaises(ValueError):
            load(example())
