# SPDX-License-Identifier: GPL-3.0-only
"""Vérifier la portée et la confidentialité de la revue IAM."""

import unittest
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

import app
import identity
from tools.review_access import review

NOW = datetime(2027, 1, 1, tzinfo=UTC)


class AccessReview(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "test.sqlite"
        self.db = app.connect(self.path)
        self.addCleanup(self.db.close)
        app.init(self.db, False)

    def test_accounts_and_evidence(self):
        with self.db:
            for name, role in (
                ("operator", "admin"),
                ("svc-fw", "editor"),
                ("old", "viewer"),
                ("off", "disabled"),
                ("new", "viewer"),
            ):
                self.db.execute(
                    "INSERT INTO accounts VALUES(?,?,'local','hidden-hash')",
                    (name, role),
                )
            for name, action, date in (
                ("operator", "login", "2026-12-02"),
                ("old", "login", "2026-12-01"),
                ("svc-fw", "tls-events", "2026-12-30"),
                ("new", "login", "2027-01-02"),
            ):
                self.db.execute(
                    "INSERT INTO events(stamp,actor,action,subject) VALUES(?,?,?,'hidden-subject')",
                    (date, name, action),
                )
            identity.event(self.db, "old", "login-failed")
            self.db.execute(
                "INSERT INTO sessions VALUES('hidden-session','operator',0)"
            )
        before = list(self.db.iterdump())
        report = review(self.path, 30, now=NOW)
        self.assertEqual(list(self.db.iterdump()), before)
        self.assertNotIn("hidden-", str(report))
        users = {r["name"]: r for r in report["accounts"]}
        self.assertEqual(users["operator"]["activity"], "recent")
        self.assertTrue(users["operator"]["web_permissions"]["decide"])
        self.assertEqual(users["old"]["activity"], "older")
        self.assertEqual(users["off"]["activity"], "disabled")
        self.assertEqual(users["new"]["activity"], "unknown")
        self.assertTrue(users["svc-fw"]["collector"])
        self.assertFalse(users["svc-fw"]["web"])
        self.assertEqual(users["svc-fw"]["activity"], "recent")

    def test_reprovision_and_missing_evidence(self):
        with self.db:
            identity.event(self.db, "user", "login")
            identity.provision(self.db, "user", "reviewer", "ldap")
        item = review(self.path, 30)["accounts"][0]
        self.assertEqual(item["activity"], "unknown")
        self.assertIsNone(item["last_evidence_utc"])
        self.assertTrue(item["provisioned_at_utc"])

    def test_reject_demo_missing_file_and_invalid_window(self):
        path = self.path.with_name("demo.sqlite")
        with self.assertRaises(FileNotFoundError):
            review(path, 30)
        with closing(app.connect(path)) as db:
            app.init(db, True)
        with self.assertRaises(ValueError):
            review(path, 30)
        for days in (0, -1, 3651, True):
            with self.assertRaises(ValueError):
                review(self.path, days)
