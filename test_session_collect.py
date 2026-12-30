# SPDX-License-Identifier: GPL-3.0-only
"""Relevés HA transactionnels sur une instance SQLite temporaire."""

import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import app
import session_collect

FLOW = {
    "src": "192.0.2.5",
    "dst": "198.51.100.5",
    "proto": "tcp",
    "src_port": 3333,
    "port": 443,
}
OBS = {
    "device": "A",
    "kind": "session",
    "observed_at": "2026-12-30T12:00:00+01:00",
    "flow": FLOW,
}


class SessionCollectTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "store.sqlite"
        with closing(sqlite3.connect(self.path)) as db, db:
            app.init(db, demo_mode=False)
            db.execute(
                "INSERT INTO accounts VALUES('svc-observe','editor','local','test')"
            )
            db.execute("INSERT INTO accounts VALUES('viewer','viewer','local','test')")
            db.execute(
                "UPDATE versions SET topology=? WHERE id=1",
                (json.dumps({"devices": ["A", "B"]}),),
            )

    def snapshot(self):
        with closing(sqlite3.connect(self.path)) as db:
            return session_collect.read(db, 1)

    def test_replace_normalizes_and_keeps_version_history(self):
        self.assertIsNone(self.snapshot())
        self.assertEqual(
            session_collect.replace(
                self.path,
                "SVC-Observe",
                1,
                {
                    "clusters": [
                        {
                            "id": "p1",
                            "vendor": "FortiGate",
                            "mode": "actif-passif",
                            "members": ["A", "B"],
                        }
                    ],
                    "observations": [OBS],
                },
            ),
            {"version": 1, "clusters": 1, "observations": 1},
        )
        self.assertEqual(
            self.snapshot()["observations"][0]["observed_at"],
            "2026-12-30T11:00:00+00:00",
        )
        session_collect.replace(self.path, "svc-observe", 1, {})
        self.assertEqual(self.snapshot(), {"clusters": [], "observations": []})
        with closing(sqlite3.connect(self.path)) as db:
            self.assertIsNone(session_collect.read(db, 2))
            self.assertEqual(
                db.execute("SELECT id,status FROM versions").fetchall(),
                [(1, "accepted")],
            )
            self.assertEqual(
                db.execute(
                    "SELECT actor,action,subject FROM events ORDER BY id"
                ).fetchall(),
                [("svc-observe", "ha-snapshot-replace", "1")] * 2,
            )

    def test_rejects_bad_base_actor_or_member(self):
        session_collect.replace(self.path, "svc-observe", 1, {})
        for actor, base, raw, error in (
            ("viewer", 1, {}, PermissionError),
            ("svc-absent", 1, {}, PermissionError),
            ("svc-observe", 2, {}, ValueError),
            (
                "svc-observe",
                1,
                {"observations": [dict(OBS, device="unknown")]},
                ValueError,
            ),
        ):
            with (
                self.subTest(actor=actor, base=base, error=error),
                self.assertRaises(error),
            ):
                session_collect.replace(self.path, actor, base, raw)
        self.assertEqual(self.snapshot(), {"clusters": [], "observations": []})

    def test_audit_error_rolls_back_replacement(self):
        session_collect.replace(self.path, "svc-observe", 1, {})
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                """CREATE TRIGGER reject_audit BEFORE INSERT ON events
                   BEGIN SELECT RAISE(FAIL,'audit indisponible'); END"""
            )
        with self.assertRaises(sqlite3.IntegrityError):
            session_collect.replace(
                self.path, "svc-observe", 1, {"observations": [OBS]}
            )
        self.assertEqual(self.snapshot(), {"clusters": [], "observations": []})

    def test_api_merges_observations_and_rechecks_version(self):
        options = {
            "origin": "https://device.test",
            "device": "A",
            "kind": "fortigate",
            "options": {"flow": FLOW},
            "ca_file": None,
        }
        with (
            patch("session_collect.connectors.Client"),
            patch("session_collect.sessions.fetch", return_value=[OBS]) as fetch,
        ):
            session_collect.collect_api(self.path, "svc-observe", 1, {}, **options)
            self.assertEqual(len(self.snapshot()["observations"]), 1)
            with self.assertRaises(PermissionError):
                session_collect.collect_api(self.path, "viewer", 1, {}, **options)
            self.assertEqual(fetch.call_count, 1)

            def version_changed(*_args):
                with closing(sqlite3.connect(self.path)) as db, db:
                    db.execute(
                        """INSERT INTO versions(id,base,status,rules,demo,topology)
                           SELECT 2,1,'accepted',rules,demo,topology FROM versions WHERE id=1"""
                    )
                return []

            fetch.side_effect = version_changed
            with self.assertRaisesRegex(ValueError, "Version active"):
                session_collect.collect_api(self.path, "svc-observe", 1, {}, **options)
            self.assertEqual(len(self.snapshot()["observations"]), 1)
