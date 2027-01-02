# SPDX-License-Identifier: GPL-3.0-only
"""Réservation des collectes, replanification et reprise après interruption."""

import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from unittest.mock import patch

import app
import device_runner


class DeviceRunnerTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "devices.sqlite"
        self.db = app.connect(self.path)
        self.addCleanup(self.db.close)

    def seed(self):
        with self.db:
            self.db.execute("""CREATE TABLE device_jobs (
                device TEXT,scope TEXT,generation INTEGER,enabled INTEGER,
                minutes INTEGER,due INTEGER,status TEXT,last_run INTEGER,
                PRIMARY KEY(device,scope)
            )""")
            device_runner.init(self.db)
            self.db.executemany(
                "INSERT INTO device_jobs VALUES('fw',?,1,1,5,100,'En attente',NULL)",
                [("config",), ("routes",)],
            )

    def state(self, scope):
        return tuple(
            self.db.execute(
                "SELECT generation,enabled,due,status,last_run FROM device_jobs WHERE scope=?",
                (scope,),
            ).fetchone()
        )

    def test_idle_without_configuration(self):
        self.assertFalse(device_runner.tick(self.path, self.fail))

    def test_success_and_retry(self):
        self.seed()

        def run(path, device, scope, generation, lease):
            self.assertEqual(
                (path, device, scope, generation, lease),
                (self.path, "fw", "config", 1, 100 + device_runner.LEASE),
            )
            # Une seconde connexion peut écrire pendant la collecte.
            with self.db:
                self.db.execute(
                    "UPDATE device_jobs SET minutes=10 WHERE scope='config'"
                )
            return "Aucune modification"

        def fail(*args):
            raise ValueError("information confidentielle")

        with patch("device_runner.time.time", return_value=100):
            self.assertTrue(device_runner.tick(self.path, run))
            self.assertTrue(device_runner.tick(self.path, fail))
            self.assertFalse(device_runner.tick(self.path, self.fail))
        self.assertEqual(self.state("config"), (1, 1, 700, "Aucune modification", 100))
        route = self.state("routes")
        self.assertEqual((*route[:3], route[4]), (1, 1, 400, 100))
        self.assertTrue(route[3].startswith("Échec"))
        self.assertNotIn("confidentielle", route[3])

    def test_settings_change_does_not_remove_active_lease(self):
        self.seed()

        def run(*args):
            with self.db:
                self.db.execute("""UPDATE device_jobs
                    SET generation=2,enabled=0,status='Désactivée',due=0 WHERE scope='config'
                """)
            self.assertFalse(device_runner.tick(self.path, self.fail))
            return "Lecture terminée"

        with patch("device_runner.time.time", return_value=100):
            self.assertTrue(device_runner.tick(self.path, run))
            self.assertTrue(device_runner.tick(self.path, lambda *args: "Routes lues"))
        self.assertEqual(self.state("config"), (2, 0, 0, "Désactivée", None))
        self.assertEqual(self.state("routes"), (1, 1, 400, "Routes lues", 100))

    def test_concurrent_claim_and_recovery(self):
        self.seed()
        ready = Barrier(2)

        def claim():
            with closing(app.connect(self.path)) as db:
                ready.wait(timeout=5)
                return device_runner._claim(db, 100)

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = [pool.submit(claim) for _ in range(2)]
            claims = [job.result(timeout=10) for job in outcomes]
        deadline = 100 + device_runner.LEASE
        original = ("fw", "config", 1, deadline)
        self.assertCountEqual(claims, [None, original])
        self.assertIsNone(device_runner._claim(self.db, deadline - 1))
        self.assertEqual(
            device_runner._claim(self.db, deadline),
            ("fw", "routes", 1, deadline + device_runner.LEASE),
        )
        device_runner._finish(self.db, original, "Périmé", deadline)
        self.assertIsNone(device_runner._claim(self.db, deadline + 1))
        self.assertEqual(self.state("routes")[3], device_runner.RUNNING)

    def test_other_equipment_available_during_claim(self):
        self.seed()
        with self.db:
            self.db.execute(
                "INSERT INTO device_jobs VALUES('lb','routes',1,1,5,100,'En attente',NULL)"
            )
        deadline = 100 + device_runner.LEASE
        self.assertEqual(
            device_runner._claim(self.db, 100), ("fw", "config", 1, deadline)
        )
        self.assertEqual(
            device_runner._claim(self.db, 100), ("lb", "routes", 1, deadline)
        )
        self.assertIsNone(device_runner._claim(self.db, 100))
