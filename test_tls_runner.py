# SPDX-License-Identifier: GPL-3.0-only
"""Tests de réservation, de reprise et de replanification TLS."""

import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from unittest.mock import patch

import app
import tls_runner


class TLSRunnerTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "tls.sqlite"
        self.db = app.connect(self.path)
        self.addCleanup(self.db.close)

    def seed(self):
        with self.db:
            self.db.execute("""CREATE TABLE tls_jobs(
                device TEXT PRIMARY KEY,generation INTEGER,enabled INTEGER,
                due INTEGER,status TEXT,last_run INTEGER,interval INTEGER)""")
            self.db.execute(
                "INSERT INTO tls_jobs VALUES('f5',1,1,100,'queued',NULL,10)"
            )

    def state(self):
        return tuple(self.db.execute("SELECT * FROM tls_jobs").fetchone())

    def test_idle_without_configuration(self):
        with (
            patch("tls_runner.time.time", return_value=100),
            patch("tls_runner.logger.warning") as warn,
        ):
            self.assertFalse(tls_runner.tick(self.path, self.fail))
            warn.assert_not_called()

    def test_success_and_retry(self):
        self.seed()
        calls = []

        def run(*call):
            calls.append(call)
            # Une seconde connexion peut écrire pendant la collecte.
            with self.db:
                self.db.execute("UPDATE tls_jobs SET interval=20")

        with patch("tls_runner.time.time", return_value=100):
            self.assertTrue(tls_runner.tick(self.path, run))
            self.assertFalse(tls_runner.tick(self.path, run))
        self.assertEqual(self.state(), ("f5", 1, 1, 120, "ok", 100, 20))
        self.assertEqual(calls, [(self.path, "f5", 1)])

        def failure(*args):
            raise ValueError("détail confidentiel")

        with patch("tls_runner.time.time", return_value=120):
            self.assertTrue(tls_runner.tick(self.path, failure))
        self.assertEqual(self.state(), ("f5", 1, 1, 140, "error", 120, 20))

    def test_scheduled_run_cannot_overwrite_saved_settings(self):
        self.seed()

        def run(*args):
            with self.db:
                self.db.execute(
                    "UPDATE tls_jobs SET generation=2,enabled=0,status='disabled',due=0"
                )

        with patch("tls_runner.time.time", return_value=100):
            self.assertTrue(tls_runner.tick(self.path, run))
            self.assertFalse(tls_runner.tick(self.path, run))
        self.assertEqual(self.state(), ("f5", 2, 0, 0, "disabled", None, 10))

    def test_concurrent_claim_and_recovery(self):
        self.seed()
        ready = Barrier(2)

        def claim():
            with closing(app.connect(self.path)) as db:
                ready.wait(timeout=5)
                return tls_runner._claim(db, 100)

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = [pool.submit(claim) for _ in range(2)]
            claims = [job.result(timeout=10) for job in outcomes]
        deadline = 100 + tls_runner.LEASE
        self.assertCountEqual(claims, [None, ("f5", 1, deadline)])
        self.assertIsNone(tls_runner._claim(self.db, deadline - 1))
        self.assertEqual(
            tls_runner._claim(self.db, deadline),
            ("f5", 1, deadline + tls_runner.LEASE),
        )
