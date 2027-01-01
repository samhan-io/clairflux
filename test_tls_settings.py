# SPDX-License-Identifier: GPL-3.0-only
"""Réglages de la collecte BIG-IP, approbation et révocation."""

import shutil
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import app
import test_tls_watch as lab
import tls_runner
import tls_settings


class SettingsTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = lab.setup_lab(Path(tmp.name) / "test.sqlite").db
        self.db = app.connect(self.path)
        self.addCleanup(self.db.close)
        with self.db:
            self.db.execute(
                "INSERT INTO accounts VALUES('operator','admin','local','test')"
            )
        self.data = {
            "id": "ADC-01",
            "generation": 0,
            "base": 1,
            "revision": 1,
            "mode": "api",
            "hostname": "lb01",
            "interval": 5,
            "timezone": "UTC",
            "enabled": True,
            "token": "example-test-secret",
        }

    def save(self, **changes):
        with self.db:
            return app.api(
                self.db,
                "save_tls_config",
                dict(self.data, **changes),
                "operator",
                "admin",
            )

    def read(self):
        return app.api(self.db, "tls_config", self.data, "operator", "admin")

    def manual(self, test, **changes):
        return tls_settings.manual(
            self.path,
            {"id": "ADC-01", "generation": 1, "base": 1, "revision": 1, **changes},
            "operator",
            "admin",
            test,
        )

    def test_manual_read_and_collect(self):
        config = self.save(mode="syslog", token="")
        with self.assertRaisesRegex(tls_settings.ManualError, "est absent"):
            self.manual(test=True)
        Path(config["filename"]).write_text(lab.log(lab.failure()), encoding="utf-8")
        self.assertIn("Fichier syslog accessible.", self.manual(test=True))
        self.assertEqual(self.read()["status"], "En attente")
        self.assertFalse(self.read()["last_success"])
        self.assertFalse(
            app.api(self.db, "tls_events", {"base": 1}, "operator", "admin")["items"]
        )
        self.assertIn("Événements ajoutés · 1.", self.manual(test=False))
        self.assertEqual(self.read()["status"], "Lecture réussie")
        self.assertFalse(tls_runner.tick(self.path, tls_settings.run))
        self.assertIn("Événements ajoutés · 0.", self.manual(test=False))

    def test_manual_checks_reservation_and_permissions(self):
        self.save()
        with self.assertRaises(tls_settings.ManualError):
            self.manual(test=False, revision=2)

        def during_read(client):
            self.assertFalse(tls_runner.tick(self.path, tls_settings.run))
            with self.assertRaisesRegex(tls_settings.ManualError, "déjà en cours"):
                self.manual(test=True)
            with self.db:
                self.db.execute(
                    "UPDATE accounts SET role='disabled' WHERE name='operator'"
                )
            return lab.log(lab.failure()).splitlines()

        with (
            patch("tls_watch.Client"),
            patch("tls_watch.ltm_events.fetch", side_effect=during_read),
            self.assertRaises(PermissionError),
        ):
            self.manual(test=False)
        self.assertFalse(self.read()["last_success"])
        self.assertFalse(
            app.api(self.db, "tls_events", {"base": 1}, "operator", "admin")["items"]
        )

    def test_restore_separate_vault(self):
        """La copie SQLite ne doit permettre aucune requête sans le coffre associé."""
        self.save()
        restored = self.path.with_name("restored.sqlite")
        with closing(app.connect(restored)) as dest:
            self.db.backup(dest)
        vault = restored.with_name(restored.name + ".tls-vault")
        with patch("tls_watch.Client") as client:
            with self.assertRaises(ValueError):
                tls_settings.run(restored, "ADC-01", 1)
            client.assert_not_called()
            self.assertFalse(vault.exists())
            vault.mkdir(mode=0o700)
            key = self.path.with_name(self.path.name + ".tls-vault") / "master.key"
            shutil.copy(key, vault / "master.key")
            with patch("tls_watch.ltm_events.fetch", return_value=[]):
                tls_settings.run(restored, "ADC-01", 1)
            client.assert_called_once_with(
                "https://fw.example.org:443", "ADC-01", self.data["token"]
            )
        with closing(app.connect(restored)) as db:
            self.assertNotIn(self.data["token"], "".join(db.iterdump()))
            self.assertEqual(
                db.execute("SELECT COUNT(*) FROM tls_job_success").fetchone()[0], 1
            )

    def test_success_survives_failure_but_not_new_settings(self):
        self.assertIsNone(self.save()["success_age_seconds"])
        with patch("tls_watch.ltm_events.fetch", return_value=[]):
            self.assertTrue(tls_runner.tick(self.path, tls_settings.run))
        first = self.read()
        self.assertTrue(first["last_success"])
        self.assertEqual(first["success_lines"], 0)
        self.assertGreaterEqual(first["success_age_seconds"], 0)
        with self.db:
            self.db.execute("UPDATE tls_jobs SET due=0")
        with patch("tls_watch.ltm_events.fetch", side_effect=OSError):
            self.assertTrue(tls_runner.tick(self.path, tls_settings.run))
        self.assertIn("Échec", self.read()["status"])
        self.assertEqual(self.read()["last_success"], first["last_success"])
        self.assertFalse(self.save(generation=1, token="")["last_success"])

    def test_api(self):
        result = self.save()
        self.assertTrue(result["has_token"])
        self.assertNotIn(self.data["token"], str(result) + "".join(self.db.iterdump()))
        self.save(generation=1, token="")
        with (
            patch("tls_watch.Client") as client,
            patch(
                "tls_watch.ltm_events.fetch",
                return_value=lab.log(lab.failure()).splitlines(),
            ),
        ):
            self.assertTrue(tls_runner.tick(self.path, tls_settings.run))
            client.assert_called_once_with(
                "https://fw.example.org:443", "ADC-01", self.data["token"]
            )
        self.assertEqual(self.read()["status"], "Lecture réussie")
        self.assertEqual(
            self.db.execute("SELECT COUNT(*) FROM tls_events").fetchone()[0], 1
        )
        self.assertFalse(self.save(generation=2, enabled=False, token="")["has_token"])
        self.assertFalse(tls_runner.tick(self.path, tls_settings.run))

    def test_revoke_in_flight(self):
        self.save()

        def revoke(client):
            self.save(generation=1, enabled=False, token="")
            return lab.log(lab.failure()).splitlines()

        with (
            patch("tls_watch.Client"),
            patch("tls_watch.ltm_events.fetch", side_effect=revoke),
        ):
            tls_runner.tick(self.path, tls_settings.run)
        self.assertFalse(self.read()["enabled"])
        self.assertFalse(
            app.api(self.db, "tls_events", {"base": 1}, "operator", "admin")["items"]
        )

    def test_guardrails(self):
        for role in ("viewer", "editor", "reviewer", "inventory_manager", "demo"):
            for route in ("tls_config", "save_tls_config"):
                with self.assertRaises(PermissionError):
                    app.api(self.db, route, self.data, "operator", role)
        for key, value in (
            ("revision", 2),
            ("base", 0),
            ("generation", 1),
            ("token", ""),
            ("interval", 4),
            ("timezone", "../UTC"),
            ("hostname", "a/b"),
        ):
            with self.assertRaises(ValueError):
                self.save(**{key: value})
        self.save()
        with self.db:
            self.db.execute("UPDATE equipment SET revision=2,host='other.test'")
        self.assertFalse(self.read()["has_token"])
        with self.assertRaises(ValueError):
            self.save(revision=2, generation=1, token="")
        with patch("tls_watch.Client") as client:
            tls_runner.tick(self.path, tls_settings.run)
            client.assert_not_called()

    def test_card_edit(self):
        self.save()
        card = lab.equipment.list_all(self.db)[0]
        with self.db:
            app.api(
                self.db,
                "save_equipment",
                dict(card, host="other.test"),
                "operator",
                "admin",
            )
        self.assertFalse(self.read()["enabled"])
        self.assertEqual(
            self.db.execute("SELECT sealed FROM tls_jobs").fetchone()[0], ""
        )
        self.assertFalse(tls_runner.tick(self.path, tls_settings.run))

    def test_file(self):
        config = self.save(mode="syslog", token="")
        Path(config["filename"]).write_text(lab.log(lab.failure()), encoding="utf-8")
        tls_runner.tick(self.path, tls_settings.run)
        self.assertEqual(self.read()["status"], "Lecture réussie")
        with self.db:
            self.db.execute("UPDATE accounts SET role='disabled' WHERE name='operator'")
        with self.assertRaises(ValueError):
            tls_settings.run(self.path, "ADC-01", 1)
