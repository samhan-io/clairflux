# SPDX-License-Identifier: GPL-3.0-only
"""Vérifier la séparation des relevés entre branches et versions."""

import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

import app
import demo_ha
import session_collect

FLOW = {
    "src": "198.18.55.6",
    "dst": "198.18.56.10",
    "proto": "tcp",
    "src_port": 51000,
    "port": 443,
    "base": 1,
    "multipath": True,
    "roundtrip": True,
}


class TraceEvidence(unittest.TestCase):
    def test_snapshot_refresh_and_candidate_isolation(self):
        with (
            tempfile.TemporaryDirectory() as folder,
            closing(sqlite3.connect(":memory:")) as sample,
            closing(sqlite3.connect(path := Path(folder) / "server.sqlite")) as db,
        ):
            app.init(sample)
            app.init(db, False)
            state = app.api(sample, "state", {})
            db.execute(
                "INSERT INTO accounts VALUES('svc-test','editor','local','test')"
            )
            db.execute(
                "UPDATE versions SET rules=?,topology=?",
                (app.encode(state["rules"]), app.encode(state["topology"])),
            )
            db.execute("""INSERT INTO versions(base,status,note,rules,topology,demo)
                SELECT 1,'pending','test',rules,topology,0 FROM versions WHERE id=1""")
            db.commit()
            cache = app.ActiveVersion()

            def branches(**extra):
                result = app.api(db, "trace", dict(FLOW, **extra), cache=cache)
                return result["paths"][0]["return_paths"]["paths"]

            self.assertNotIn("stateful", branches()[0])
            snap = demo_ha.evidence(
                state["topology"]["devices"], datetime.now(UTC), FLOW
            )
            session_collect.replace(path, "svc-test", 1, snap)
            regular, alternate = branches()
            self.assertEqual(regular["stateful"]["status"], "unknown")
            self.assertEqual(alternate["stateful"]["status"], "blocked")
            self.assertEqual(alternate["stateful"]["source"], "snapshot")
            self.assertNotIn("stateful", branches(candidate=2)[1])
            session_collect.replace(path, "svc-test", 1, {})
            self.assertEqual(branches()[1]["stateful"]["status"], "unknown")
