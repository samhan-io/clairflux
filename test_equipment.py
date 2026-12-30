# SPDX-License-Identifier: GPL-3.0-only
"""Registre, historique et audit sur des connexions SQLite réelles."""

import sqlite3
import unittest
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import app
import equipment

CARD = {
    "id": "FW-Étage",
    "technology": "fortinet-fortigate",
    "transport": "api",
    "host": "FW.Example.ORG",
    "port": 443,
    "model": "",
    "release": "",
    "site": "Lyon",
    "context": "LAN",
    "archived": False,
    "revision": 0,
}


class EquipmentTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "equipment.sqlite"
        self.db = app.connect(self.path)
        self.addCleanup(self.db.close)
        app.init(self.db, False)
        equipment.init(self.db)

    def test_persistence_audit_and_versions(self):
        before = app.fetch(self.db)
        first = equipment.save(self.db, CARD, "editor")
        self.assertEqual(first["host"], "fw.example.org")
        self.assertEqual(first["revision"], 1)
        self.assertEqual(CARD["revision"], 0)
        second = equipment.save(
            self.db, dict(first, transport="ssh", port=22, host="2001:0DB8::1"), "admin"
        )
        self.assertEqual(second["host"], "2001:db8::1")
        archived = equipment.save(self.db, dict(second, archived=True), "editor")
        self.assertEqual(equipment.list_all(self.db), [archived])
        restored = equipment.save(self.db, dict(archived, archived=False), "admin")
        with closing(sqlite3.connect(self.path)) as db:
            equipment.init(db)
            self.assertEqual(equipment.list_all(db), [restored])
            rows = equipment.history(db, CARD["id"])
            self.assertEqual([r["revision"] for r in rows], [4, 3, 2, 1])
            for row, expected in zip(
                rows, [restored, archived, second, first], strict=True
            ):
                self.assertEqual(
                    datetime.fromisoformat(row.pop("changed_at")).utcoffset(),
                    timedelta(),
                )
                self.assertEqual(
                    row.pop("changed_by"), "editor" if row["revision"] % 2 else "admin"
                )
                self.assertEqual(row, expected)
            self.assertEqual(
                [
                    r[0]
                    for r in db.execute(
                        "SELECT action FROM events WHERE subject=? ORDER BY id",
                        (CARD["id"],),
                    )
                ],
                [
                    "equipment-create",
                    "equipment-update",
                    "equipment-archive",
                    "equipment-restore",
                ],
            )
        self.assertEqual(app.fetch(self.db), before)

    def test_history_is_append_only(self):
        equipment.save(self.db, CARD, "editor")
        for sql in (
            "UPDATE equipment_history SET changed_by='other'",
            "DELETE FROM equipment_history",
            "INSERT OR REPLACE INTO equipment_history SELECT * FROM equipment_history",
        ):
            with (
                self.subTest(sql=sql),
                self.assertRaises(sqlite3.IntegrityError),
                self.db,
            ):
                self.db.execute(sql)
        self.assertEqual(
            equipment.history(self.db, CARD["id"])[0]["changed_by"], "editor"
        )

    def test_multiple_contexts_and_duplicates(self):
        equipment.save(self.db, CARD, "editor")
        other = equipment.save(
            self.db, dict(CARD, id="FW-DMZ", context="DMZ"), "editor"
        )
        self.assertEqual(len(equipment.list_all(self.db)), 2)
        for changes in (
            {},
            {"id": "fw-étage"},
            {"id": "fw-étage", "revision": 1},
            {"id": "missing", "revision": 1},
        ):
            with self.subTest(fields=changes), self.assertRaises(ValueError):
                equipment.save(self.db, {**CARD, **changes}, "editor")
        self.assertEqual(equipment.list_all(self.db)[0], other)

    def test_optimistic_lock(self):
        first = equipment.save(self.db, dict(CARD, host="192.0.2.1"), "editor")
        with closing(app.connect(self.path)) as concurrent:
            old = equipment.list_all(concurrent)[0]
            current = equipment.save(self.db, dict(first, release="7.6.1"), "admin")
            with self.assertRaises(ValueError):
                equipment.save(concurrent, dict(old, model="old"), "editor")
            self.assertFalse(concurrent.in_transaction)
            self.assertEqual(equipment.list_all(concurrent), [current])
            self.assertEqual(len(equipment.history(concurrent, current["id"])), 2)

    def test_atomic_audit_and_outer_transaction(self):
        for nested in (False, True):
            if nested:
                self.db.execute("BEGIN IMMEDIATE")
            with (
                patch.object(equipment.identity, "event", side_effect=RuntimeError),
                self.assertRaises(RuntimeError),
            ):
                equipment.save(self.db, CARD, "editor")
            self.assertEqual(self.db.in_transaction, nested)
            self.assertEqual(equipment.list_all(self.db), [])
            self.assertEqual(equipment.history(self.db, CARD["id"]), [])
        equipment.save(self.db, CARD, "editor")
        self.db.rollback()
        self.assertEqual(equipment.list_all(self.db), [])
        self.assertEqual(equipment.history(self.db, CARD["id"]), [])

    def test_invalid_hosts(self):
        for host in (
            "",
            None,
            123,
            "bad_host",
            "user@example.org",
            "user:secret@example.net",
            "[::1]:443",
            "fe80::1%1",
            "fw:443",
            "https://fw",
            "fw/path",
            "fw?key",
            "a..b",
            "127.1",
            "01.02.03.04",
            "999.1.1.1",
            "0x7f000001",
            "-fw",
            "fw-",
            "x" * 64 + ".org",
            "fw\n",
        ):
            with self.subTest(host=host), self.assertRaises(ValueError):
                equipment.save(self.db, dict(CARD, host=host), "editor")

    def test_strict_schema(self):
        for field in CARD:
            with self.subTest(missing=field), self.assertRaises(ValueError):
                equipment.save(
                    self.db, {k: v for k, v in CARD.items() if k != field}, "editor"
                )
        for key, value in (
            ("id", " "),
            ("id", "a\nb"),
            ("transport", "https"),
            ("password", "dummy"),
            ("token", "dummy"),
            ("model", "password=test"),
            ("context", "Bearer dummy"),
            ("site", "https://example.org"),
            ("release", None),
            ("context", "x" * 161),
            ("technology", "bad"),
            ("archived", 0),
            ("revision", True),
            ("revision", -1),
            ("port", 0),
            ("port", True),
            ("port", "443"),
            ("port", 65536),
        ):
            with self.subTest(field=key), self.assertRaises(ValueError):
                equipment.save(self.db, {**CARD, key: value}, "editor")
        self.assertEqual(equipment.list_all(self.db), [])
