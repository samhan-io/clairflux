# SPDX-License-Identifier: GPL-3.0-only
"""Séparer les droits de gestion, la consultation et les contextes de collecte."""

import sqlite3
import unittest
from contextlib import closing

import app
import collect
from test_equipment import CARD


class RegistryAccess(unittest.TestCase):
    def test_roles_and_demo(self):
        with closing(sqlite3.connect(":memory:")) as db:
            app.init(db, False)
            for role in ("viewer", "editor", "reviewer", "demo"):
                with self.assertRaises(PermissionError):
                    app.api(db, "save_equipment", CARD, role, role)
            saved = app.api(db, "save_equipment", CARD, "operator", "admin")
            for role in ("viewer", "editor", "reviewer", "admin"):
                data = app.api(db, "equipment", {}, role, role)
                self.assertEqual(data["items"], [saved])
                self.assertEqual(data["drivers"]["fortinet-fortigate"], ["api", "ssh"])
                result = app.api(
                    db, "equipment_history", {"id": CARD["id"]}, role, role
                )
                self.assertEqual(result["items"][0]["changed_by"], "operator")
                self.assertEqual(app.api(db, "state", {}, role, role)["registered"], 1)
        with closing(sqlite3.connect(":memory:")) as db:
            app.init(db, True)
            for route in ("equipment", "save_equipment", "equipment_history"):
                with self.assertRaises(PermissionError):
                    app.api(db, route, CARD, "operator", "admin")

    def test_context_must_match(self):
        for kind, field, value in (
            ("fortigate", "vdom", "LAB"),
            ("fortiroutes", "vdom", "LAB"),
            ("panos", "vsys", "vsys2"),
            ("bigip", "route_domain", 12),
        ):
            with self.subTest(kind=kind):
                collect.check_context(kind, str(value), {field: value})
                with self.assertRaises(ValueError):
                    collect.check_context(kind, str(value), {})
