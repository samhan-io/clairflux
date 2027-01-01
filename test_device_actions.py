# SPDX-License-Identifier: GPL-3.0-only
"""Vérification des actions depuis une session Web réelle sur une base temporaire."""

import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import app
import equipment
import identity
import test_api_fortigate as fg
import test_api_panos as pan
import test_api_stormshield as sns
from test_equipment import CARD
from test_routing import rule

ORIGIN = "http://127.0.0.1:8765"


class WebActionsTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "web.sqlite"
        self.client = app.create_app(self.path, ORIGIN).test_client()
        self.db = app.connect(self.path)
        self.addCleanup(self.db.close)
        password = "test-operator-1234567"
        with self.db:
            identity.provision(self.db, "operator", "admin", password=password)
            for name, tech in (
                ("FW", "fortinet-fortigate"),
                ("PA", "palo-alto-panos"),
                ("SNS", "stormshield-sns"),
                ("ADC", "f5-bigip-ltm"),
            ):
                equipment.save(
                    self.db,
                    dict(CARD, id=name, technology=tech, context=""),
                    "operator",
                )
        self.assertEqual(
            self.post("login", username="operator", password=password).status_code, 200
        )
        self.data = {
            "id": "FW",
            "origin": "https://fw.example.org:443",
            "base": 1,
            "revision": 1,
            "options": {},
            "secret": "dummy-secret",
        }

    def post(self, route, **data):
        return self.client.post(
            "/api/" + route, base_url=ORIGIN, headers={"Origin": ORIGIN}, json=data
        )

    def action(self, route="device_test", **data):
        result = self.post(route, **dict(self.data, **data))
        self.assertNotIn("dummy-secret", result.get_data(as_text=True))
        self.assertEqual(result.status_code, 200)
        return result.json

    def test_test_and_reconcile(self):
        with patch("device_drivers.probe") as probe:
            self.assertTrue(self.action()["ok"])
            probe.assert_called_once()
        self.assertEqual(
            self.db.execute("SELECT COUNT(*) FROM versions").fetchone()[0], 1
        )
        with patch("device_drivers.fetch", return_value=[rule("FW")]):
            first = self.action("device_collect")
            self.assertTrue(first["ok"], first)
            self.assertIn("déjà en attente", str(self.action("device_collect")))
        self.assertEqual(app.fetch(self.db)[1], 1)
        self.assertEqual(
            tuple(
                self.db.execute(
                    "SELECT author,status FROM versions WHERE id=2"
                ).fetchone()
            ),
            ("operator", "pending"),
        )
        self.assertNotIn("dummy-secret", "".join(self.db.iterdump()))

    def test_firewall_drivers(self):
        for name, client, options in (
            ("FW", fg.FixtureClient(), {}),
            ("PA", pan._Firewall(), pan.ZONES),
            ("SNS", sns.Session(sns.policy(sns.RULE)), {}),
        ):
            client.device = name
            with (
                self.subTest(name=name),
                patch("connectors.Client", return_value=client),
            ):
                result = self.action(
                    "device_collect", id=name, username="demo", options=options
                )
                self.assertTrue(result["ok"], result)

    def test_reject_before_network_and_redact(self):
        with patch("connectors.Client") as client:
            for changes in (
                {"base": 4},
                {"origin": "https://other.invalid:443"},
                {"revision": 2},
                {"id": "SNS"},
                {"secret": ""},
            ):
                self.assertFalse(self.action(**changes)["ok"])
            client.assert_not_called()
        for error in (
            ValueError("dummy-secret"),
            ConnectionRefusedError("dummy-secret"),
            ValueError("Réponse HTTPS non acceptée (403)."),
        ):
            with patch("device_drivers.probe", side_effect=error):
                self.assertFalse(self.action()["ok"])
        self.assertEqual(self.post("logout").status_code, 200)
        self.assertEqual(self.post("device_test", **self.data).status_code, 401)

    def test_register_changes_during_read(self):
        def changed(*args):
            with closing(app.connect(self.path)) as db, db:
                db.execute("UPDATE equipment SET revision=revision+1 WHERE id='FW'")
            return [rule("FW")]

        with patch("device_drivers.fetch", side_effect=changed):
            self.assertFalse(self.action("device_collect")["ok"])
        self.assertEqual(
            self.db.execute("SELECT COUNT(*) FROM versions").fetchone()[0], 1
        )
        self.assertEqual(
            self.db.execute(
                "SELECT COUNT(*) FROM events WHERE action='device-collect-failed'"
            ).fetchone()[0],
            1,
        )

    def test_revocation(self):
        def revoke(*args):
            with closing(app.connect(self.path)) as db, db:
                db.execute("DELETE FROM sessions")
            return [rule("FW")]

        with patch("device_drivers.fetch", side_effect=revoke):
            self.assertEqual(self.post("device_collect", **self.data).status_code, 403)
        self.assertEqual(
            self.db.execute("SELECT COUNT(*) FROM versions").fetchone()[0], 1
        )

    def test_reader(self):
        with self.db:
            self.db.execute("UPDATE accounts SET role='viewer'")
        for route in ("device_test", "device_collect", "tls_test", "tls_now"):
            self.assertEqual(self.post(route, **self.data).status_code, 403)
