# SPDX-License-Identifier: GPL-3.0-only
"""Collecte sans réseau réel, sur une base serveur éphémère."""

import secrets
import ssl
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import app
import collect
import identity


class CollectionTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.db = Path(folder.name) / "local.sqlite"
        self.text = collect.read_export(app.ROOT / "fixtures/vendors/fortigate.conf")
        with closing(app.connect(self.db)) as db, db:
            app.init(db, False)
            identity.provision(
                db, "svc-test", "editor", password=secrets.token_urlsafe(24)
            )

    def test_submit(self):
        args = (self.db, "svc-test", "fortigate", "lab", self.text)
        first = collect.submit(*args)
        self.assertEqual(first["status"], "created")
        self.assertEqual(
            collect.submit(*args), {"status": "pending", "id": first["id"]}
        )
        with closing(app.connect(self.db)) as db, db:
            self.assertEqual(app.fetch(db), ([], 1))
            self.assertEqual(
                db.execute(
                    "SELECT COUNT(*) FROM versions WHERE status='pending'"
                ).fetchone()[0],
                1,
            )
            self.assertEqual(
                db.execute(
                    "SELECT author FROM versions WHERE status='pending'"
                ).fetchone()[0],
                "svc-test",
            )
            app.api(
                db,
                "decide",
                {"base": 1, "id": first["id"], "status": "accepted"},
                "review",
                "reviewer",
            )
        self.assertEqual(collect.submit(*args)["status"], "unchanged")
        from tools.review_access import review

        with closing(app.connect(self.db)) as db:
            log = db.execute("""SELECT action,subject FROM events
                WHERE action LIKE 'collection-%' ORDER BY id""")
            self.assertEqual(
                [tuple(row) for row in log],
                [
                    ("collection-created", "lab"),
                    ("collection-pending", "lab"),
                    ("collection-unchanged", "lab"),
                ],
            )
        account = review(self.db, 30)["accounts"][0]
        self.assertEqual(account["evidence_type"], "collection-unchanged")
        self.assertEqual(account["activity"], "recent")

    def test_temporary_proposal_is_not_a_permanent_match(self):
        args = (self.db, "svc-test", "fortigate", "lab", self.text)
        first = collect.submit(*args)
        with closing(app.connect(self.db)) as db, db:
            db.execute(
                "UPDATE versions SET expires_on='2099-12-31' WHERE id=?", (first["id"],)
            )
        second = collect.submit(*args)
        self.assertEqual(second["status"], "created")
        self.assertNotEqual(first["id"], second["id"])
        self.assertEqual(
            collect.submit(*args), {"status": "pending", "id": second["id"]}
        )

    def test_refusals(self):
        with self.assertRaises(PermissionError):
            collect.submit(self.db, "svc-absent", "fortigate", "lab", self.text)
        with self.assertRaises(ValueError):
            collect.submit(self.db, "svc-test", "fortigate", "lab", "invalid")
        with closing(app.connect(self.db)) as db, db:
            db.execute("UPDATE accounts SET role='admin'")
        with self.assertRaises(PermissionError):
            collect.submit(self.db, "svc-test", "fortigate", "lab", self.text)

    @patch("collect.HTTPSConnection")
    def test_https(self, conn):
        for url in (
            "http://example.org/a",
            "https://name@example.org/a",
            "https://example.org/a?q=1",
        ):
            with self.assertRaises(ValueError):
                collect.read_export(url, True)
        conn.assert_not_called()
        response = conn.return_value.getresponse.return_value.__enter__.return_value
        response.status = 302
        url = "https://example.org/a"
        with self.assertRaises(ValueError):
            collect.read_export(url, True)
        self.assertEqual(conn.return_value.request.call_count, 1)
        ctx = conn.call_args.kwargs["context"]
        self.assertTrue(ctx.check_hostname)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        response.status = 200
        response.getheader.side_effect = lambda name, default=None: default
        response.read.return_value = b"data"
        with patch.dict("os.environ", {"CLAIRFLUX_EXPORT_TOKEN": "synthetic"}):
            self.assertEqual(collect.read_export(url, True, True), "data")
        conn.return_value.request.assert_called_with(
            "GET", "/a", headers={"Authorization": "Bearer synthetic"}
        )
