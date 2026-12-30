# SPDX-License-Identifier: GPL-3.0-only
"""Résolution de la cible d'inventaire par le collecteur, sans réseau."""

import io
import os
import sys
import tempfile
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import app
import collect
import equipment
from test_routing import rule


class RegisteredCollectionTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = Path(temp.name) / "test.sqlite"
        with closing(app.connect(self.db)) as db, db:
            app.init(db, False)
            equipment.init(db)
            db.execute(
                "INSERT INTO accounts VALUES('svc-test','editor','local','test')"
            )
        self.fields = {
            "id": "FW-LAB",
            "technology": "fortinet-fortigate",
            "transport": "api",
            "host": "2001:db8::11",
            "port": 8443,
            "model": "",
            "release": "",
            "site": "",
            "context": "",
            "archived": False,
            "revision": 0,
        }
        self.record = self.save(self.fields)

    def save(self, data):
        with closing(app.connect(self.db)) as db, db:
            return equipment.save(db, data, "test")

    def test_registered_source_and_driver_override(self):
        for host, origin in (
            ("2001:db8::11", "https://[2001:db8::11]:8443"),
            ("192.0.2.11", "https://192.0.2.11:8443"),
            ("fw.lab.test", "https://fw.lab.test:8443"),
        ):
            if host != self.record["host"]:
                self.record = self.save(dict(self.record, host=host))
            for kind in (None, "fortiroutes"):
                with self.subTest(host=host, kind=kind):
                    self.assertEqual(
                        collect._equipment_source(
                            self.db,
                            "svc-test",
                            "FW-LAB",
                            kind,
                            self.record["revision"],
                            origin,
                        ),
                        (origin, kind or "fortigate", "FW-LAB"),
                    )

    def test_refuses_unapproved_or_incompatible_source(self):
        origin = "https://[2001:db8::11]:8443"
        for device, kind, revision, expected in (
            ("wrong-id", None, 1, origin),
            ("FW-LAB", "panos", 1, origin),
            ("FW-LAB", None, 42, origin),
            ("FW-LAB", None, 1, "https://other.invalid:8443"),
        ):
            with (
                self.subTest(device=device, kind=kind, revision=revision),
                self.assertRaises(ValueError),
            ):
                collect._equipment_source(
                    self.db, "svc-test", device, kind, revision, expected
                )
        for change in ({"archived": True}, {"transport": "ssh"}):
            self.record = self.save(
                self.record | {"archived": False, "transport": "api"} | change
            )
            with self.assertRaises(ValueError):
                collect._equipment_source(
                    self.db, "svc-test", "FW-LAB", None, self.record["revision"], origin
                )

    def cli(self, *args):
        argv = ["collect.py", "--db", str(self.db), "--account", "svc-test", *args]
        with (
            patch.object(sys, "argv", argv),
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()),
        ):
            collect.main()

    def test_cli_routes_identity_and_rechecks_registration(self):
        flags = ("--equipment", "FW-LAB", "--revision", "1")
        origin = "https://[2001:db8::11]:8443"
        with (
            patch.dict(
                os.environ,
                {
                    "CLAIRFLUX_EXPECTED_ORIGIN": origin,
                    "CLAIRFLUX_API_SECRET": "fake-secret",
                },
            ),
            patch("collect.connectors.Client") as client,
            patch("collect.connectors.fetch", return_value=[rule("FW-LAB")]) as fetch,
        ):
            client.return_value.device = "FW-LAB"
            self.cli(*flags)
            client.assert_called_once_with(origin, "FW-LAB", "fake-secret", "", None)
            fetch.assert_called_once_with("fortigate", client.return_value, {})

            def reconfigure(*_args):
                self.save(dict(self.record, host="new.lab.test"))
                return [rule("FW-LAB", id="after-change")]

            fetch.side_effect = reconfigure
            with self.assertRaises(SystemExit) as result:
                self.cli(*flags)
            self.assertEqual(result.exception.code, 1)
        with closing(app.connect(self.db)) as db:
            self.assertEqual(
                db.execute(
                    "SELECT COUNT(*) FROM versions WHERE status='pending'"
                ).fetchone()[0],
                1,
            )

    def test_cli_rejects_mixed_sources_before_connecting(self):
        with patch("collect.connectors.Client") as client:
            for conflicting in (
                ("--api", "https://wrong.test"),
                ("--file", "rules.json"),
                ("--url", "https://wrong.test/export"),
                ("--aws",),
                ("--device", "OTHER"),
                ("--bearer",),
            ):
                with self.subTest(flags=conflicting), self.assertRaises(SystemExit):
                    self.cli("--equipment", "FW-LAB", *conflicting)
            client.assert_not_called()
