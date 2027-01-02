# SPDX-License-Identifier: GPL-3.0-only
"""Planification et révocation sur le serveur avec des sources synthétiques."""

import json
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import app
import device_runner
import device_schedule
import equipment
import identity
import test_api_fortigate as fg
import test_fortiroutes as routes
from test_equipment import CARD
from test_routing import rule

ORIGIN = "http://127.0.0.1:8765"


class ScheduleTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "db.sqlite"
        self.client = app.create_app(self.path, ORIGIN).test_client()
        self.db = app.connect(self.path)
        self.addCleanup(self.db.close)
        password = "admin-demo-password"
        with self.db:
            identity.provision(self.db, "operator", "admin", password=password)
            self.db.execute(
                "UPDATE versions SET topology=?",
                (json.dumps({"devices": ["FW", "R1"]}),),
            )
            for device, technology in (
                ("FW", "fortinet-fortigate"),
                ("PA", "palo-alto-panos"),
                ("ADC", "f5-bigip-ltm"),
                ("SNS", "stormshield-sns"),
            ):
                equipment.save(
                    self.db,
                    dict(CARD, id=device, context="", technology=technology),
                    "operator",
                )
        self.post("login", {"username": "operator", "password": password})
        self.data = {
            "id": "FW",
            "origin": "https://fw.example.org:443",
            "revision": 1,
            "generation": 0,
            "secret": "protected-test-secret",
            "username": "",
            "config": {"minutes": 60, "enabled": True, "options": {}},
            "routes": {
                "minutes": 15,
                "enabled": True,
                "options": {"gateways": {"192.0.2.1": "R1"}},
            },
        }

    def post(self, route, data, status=200):
        result = self.client.post(
            "/api/" + route, base_url=ORIGIN, headers={"Origin": ORIGIN}, json=data
        )
        self.assertEqual(result.status_code, status, result.json)
        self.assertNotIn("protected-test", str(result.json))
        return result.json

    def save(self, status=200, **changes):
        return self.post("save_device_schedule", dict(self.data, **changes), status)

    def state(self):
        return self.post("device_schedule", {"id": "FW"})

    def tick(self):
        return device_runner.tick(self.path, device_schedule.run)

    def test_persistent_projected_changes(self):
        self.save()
        with closing(app.connect(self.path)) as db:
            app.init(db, False)
        fw = fg.FixtureClient()
        fw.device = "FW"
        router = routes.Firewall(ipv4=routes.reply(4, [routes.route()]))
        router.device = "FW"
        with patch("connectors.Client", side_effect=[fw, router]):
            self.assertTrue(self.tick())
            self.assertTrue(self.tick())
            self.assertFalse(self.tick())
        state = self.state()
        for scope in ("config", "routes"):
            self.assertIn("Proposition créée", state[scope]["status"], state)
            self.assertTrue(state[scope]["last_run"])
            self.assertTrue(state[scope]["next_run"])
        self.assertEqual(app.fetch(self.db), ([], 1))
        self.assertEqual(
            self.db.execute(
                "SELECT COUNT(*) FROM versions WHERE status='pending' AND author='operator'"
            ).fetchone()[0],
            2,
        )

    def test_all_vendors(self):
        for name, config, extra in (
            ("FW", {}, {}),
            ("PA", {}, {"virtual_router": "default"}),
            ("SNS", {}, {"family": "ipv4"}),
            ("ADC", {"virtuals": ["/Common/web"]}, {}),
        ):
            with self.subTest(device=name):
                user = "protected-test-reader" if name == "SNS" else ""
                saved = self.save(
                    id=name,
                    username=user,
                    config=dict(self.data["config"], options=config),
                    routes=dict(self.data["routes"], options={"gateways": {}, **extra}),
                )
                self.assertTrue(saved["has_secret"])
                with patch("device_drivers.probe") as probe:
                    result = self.post(
                        "device_test",
                        dict(
                            self.data,
                            id=name,
                            base=1,
                            generation=1,
                            options={},
                            use_saved=True,
                            secret="",
                        ),
                    )
                    self.assertTrue(result["ok"], result)
                    client = probe.call_args.args[0]
                    self.assertEqual(
                        (client.username, client.secret), (user, self.data["secret"])
                    )
        self.assertNotIn("protected-test", "".join(self.db.iterdump()))

    def test_clear_during_collection(self):
        self.save()

        def clear(*args):
            self.save(generation=1, clear=True, secret="")
            return [rule("FW")], {}

        with patch("device_reads.read", side_effect=clear):
            self.assertTrue(self.tick())
        self.assertFalse(self.state()["has_secret"])
        self.assertFalse(self.tick())
        self.assertEqual(
            self.db.execute("SELECT COUNT(*) FROM versions").fetchone()[0], 1
        )

    def test_suspension_and_role(self):
        self.save()
        with self.db:
            identity.provision(
                self.db, "operator", "viewer", password="demo-long-password"
            )
        with patch("connectors.Client") as client:
            self.tick()
            client.assert_not_called()
        self.post("login", {"username": "operator", "password": "demo-long-password"})
        self.save(403)
        self.post("device_schedule", {"id": "FW"}, 403)

    def test_independent_plans(self):
        self.save()
        with patch("device_reads.read", return_value=([rule("FW")], {})):
            self.assertTrue(self.tick())
        config = self.state()["config"]
        saved = self.save(
            generation=1, secret="", routes=dict(self.data["routes"], minutes=35)
        )
        self.assertEqual(config, saved["config"])
        self.assertEqual(saved["routes"]["minutes"], 35)

    def test_change_card(self):
        self.save()
        card = next(x for x in equipment.list_all(self.db) if x["id"] == "FW")
        self.post("save_equipment", dict(card, host="other.example.org"))
        self.assertFalse(self.state()["has_secret"])
        self.assertFalse(self.tick())

    def test_stale_and_pause(self):
        self.save(400, revision=2)
        self.save(400, config=dict(self.data["config"], minutes=0))
        self.save(
            400, config=dict(self.data["config"], options={"secret": "protected-test"})
        )
        self.save()
        self.save(400)
        state = self.save(
            generation=1,
            secret="",
            config=dict(self.data["config"], enabled=False),
            routes=dict(self.data["routes"], enabled=False),
        )
        self.assertTrue(state["has_secret"])
        self.assertFalse(self.tick())
        self.assertEqual(state["routes"]["options"], self.data["routes"]["options"])
