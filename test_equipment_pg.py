# SPDX-License-Identifier: GPL-3.0-only
"""Tests sur une base PostgreSQL de laboratoire dédiée et sur SQLite."""

import os
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import app
import equipment
import equipment_pg
from test_equipment import CARD
from tools.check_registry import check, compare


class RegistryBackend(unittest.TestCase):
    def test_journal_alignment(self):
        events = [
            ("a", "ops", "equipment-" + action)
            for action in ("create", "archive", "restore", "update")
        ]
        rows = [("a", n, "ops", n == 2) for n in range(1, 5)]
        self.assertEqual(compare(events, rows)["differences"], [])
        for altered, position in (
            (rows[:-1], 4),
            (rows[1:], 1),
            (rows[:1] + [("a", 2, "other", True)], 2),
            (rows + [("a", 5, "ops", False)], 5),
        ):
            self.assertEqual(
                compare(events, altered)["differences"][0]["first_difference"], position
            )

    def test_manager_separation(self):
        with closing(app.connect(":memory:")) as db:
            app.init(db, False)
            saved = app.api(db, "save_equipment", CARD, "ops", "inventory_manager")
            self.assertEqual(saved["revision"], 1)
            for route in ["propose", "decide"]:
                with self.assertRaises(PermissionError):
                    app.api(db, route, {}, "ops", "inventory_manager")
            with (
                patch.dict(os.environ, CLAIRFLUX_EQUIPMENT_DSN=""),
                self.assertRaises(equipment_pg.EquipmentUnavailable),
            ):
                equipment.list_all(db)

    @unittest.skipUnless(
        os.getenv("CLAIRFLUX_TEST_EQUIPMENT_DSN"), "PostgreSQL de test non configuré"
    )
    def test_real_postgres(self):
        from psycopg import sql

        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "test.sqlite"
            with closing(app.connect(path)) as db:
                app.init(db, False)
                saved = equipment.save(db, CARD, "ops")
            with patch.dict(
                os.environ,
                CLAIRFLUX_EQUIPMENT_DSN=os.environ["CLAIRFLUX_TEST_EQUIPMENT_DSN"],
            ):
                with (
                    closing(app.connect(path)) as db,
                    self.assertRaises(equipment_pg.EquipmentUnavailable),
                ):
                    app.init(db, False)
                equipment_pg.migrate(path)
                with closing(app.connect(path)) as db:
                    app.init(db, False)
                    bound = equipment_pg.external(db)
                    try:
                        self.assertEqual(check(path)["differences"], [])
                        self.assertEqual(equipment.list_all(db), [saved])
                        # PostgreSQL valide la révision, puis SQLite perd son événement.
                        db.execute("BEGIN")
                        equipment.save(db, dict(saved, archived=True), "ops")
                        db.rollback()
                        self.assertEqual(
                            check(path)["differences"],
                            [
                                {
                                    "device": CARD["id"],
                                    "first_difference": 2,
                                    "events": 1,
                                    "revisions": 2,
                                }
                            ],
                        )
                        with self.assertRaises(ValueError):
                            equipment.save(db, saved, "ops")
                        self.assertTrue(equipment.summary(db)[0]["archived"])
                        self.assertEqual(
                            [x["revision"] for x in equipment.history(db, CARD["id"])],
                            [2, 1],
                        )
                        self.assertEqual(
                            app.api(db, "state", {}, "viewer", "viewer")["registered"],
                            0,
                        )
                    finally:
                        with equipment_pg.connection() as conn:
                            conn.execute(
                                sql.SQL("DROP SCHEMA {} CASCADE").format(
                                    sql.Identifier("cf_registry_" + bound)
                                )
                            )
            with (
                closing(app.connect(path)) as db,
                self.assertRaises(equipment_pg.EquipmentUnavailable),
            ):
                equipment.list_all(db)
