# SPDX-License-Identifier: GPL-3.0-only
"""Référence de changement et simulation hors ligne sur les versions liées."""

import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

import app
from tools.compare_paths import compare_request


class TicketTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "test.sqlite"
        self.db = app.connect(self.path)
        self.addCleanup(self.db.close)
        app.init(self.db)
        rules, base = app.fetch(self.db)
        rules[0]["action"] = "deny"
        self.data = {
            "base": base,
            "kind": "json",
            "text": app.encode(rules),
            "editing": True,
            "note": "Essai",
        }

    def test_reference_and_comparison_after_decision(self):
        ticket = "OPS:2027/001-A"
        with self.db:
            proposal = app.api(self.db, "propose", dict(self.data, ticket=ticket))
        self.assertEqual(app.api(self.db, "review", proposal)["ticket"], ticket)
        flow = {
            "device": "FW-PAR-01",
            "src": "10.10.1.5",
            "dst": "10.20.0.10",
            "proto": "tcp",
            "port": 443,
        }
        for status in ("pending", "accepted"):
            with self.subTest(status=status):
                if status == "accepted":
                    with self.db:
                        app.api(
                            self.db, "decide", dict(proposal, base=1, status=status)
                        )
                result = compare_request(self.path, proposal["id"], **flow)
                self.assertEqual(
                    result["request"],
                    dict(proposal, ticket=ticket, base=1, status=status),
                )
                self.assertTrue(result["changed"])
                self.assertEqual(result["after"]["statuses"], ["denied"])
                self.assertEqual(
                    app.api(self.db, "state", {})["history"][0]["ticket"], ticket
                )
        with self.assertRaises(ValueError):
            compare_request(self.path, 1, **flow)

    def test_invalid_reference(self):
        for ticket in (None, False, 7, "-bad", "CHG 1", "X" * 81, "X\n", "<b>"):
            with self.subTest(ticket=ticket), self.assertRaises(ValueError):
                app.api(self.db, "propose", dict(self.data, ticket=ticket))
        self.assertEqual(len(app.api(self.db, "state", {})["history"]), 1)

    def test_existing_database(self):
        with closing(app.connect(":memory:")) as db:
            app.init(db)
            db.execute("ALTER TABLE versions DROP COLUMN ticket")
            app.init(db)
            self.assertEqual(app.api(db, "state", {})["history"][0]["ticket"], "")
