# SPDX-License-Identifier: GPL-3.0-only
"""Contrôles des échéances et justificatifs dans la base de revue."""

import unittest
from datetime import UTC, datetime

import app
import identity
from test_equipment import CARD


class ChangeLifecycle(unittest.TestCase):
    def setUp(self):
        self.db = app.connect(":memory:")
        self.addCleanup(self.db.close)
        app.init(self.db, False)
        self.data = {
            "base": 1,
            "kind": "topology",
            "note": "Accès temporaire",
            "text": '{"devices":["lab"],"routes":[],"nat":[]}',
        }

    def propose(self, expires):
        return app.api(
            self.db, "propose", dict(self.data, expires_on=expires), "author", "editor"
        )["id"]

    def decide(self, number, status):
        app.api(
            self.db,
            "decide",
            {"id": number, "status": status, "base": 1},
            "other",
            "reviewer",
        )

    def test_expired_can_only_be_rejected(self):
        for value in ("2000-01-01", "2099-01-32", "20990101", False, None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.propose(value)
        number = self.propose("2099-01-01")
        self.db.execute(
            "UPDATE versions SET expires_on='2000-01-01' WHERE id=?", (number,)
        )
        self.assertTrue(app.api(self.db, "review", {"id": number})["expired"])
        with self.assertRaises(ValueError):
            self.decide(number, "accepted")
        self.decide(number, "rejected")
        self.assertEqual(app.fetch(self.db)[1], 1)

    def test_declaration_is_separate_from_acceptance(self):
        number = self.propose(datetime.now(UTC).date().isoformat())

        def record(role, reference="DEP-1", base=number):
            return app.api(
                self.db,
                "record_deployment",
                {"id": number, "base": base, "reference": reference},
                "ops",
                role,
            )

        with self.assertRaises(ValueError):
            record("admin", base=1)
        self.decide(number, "accepted")
        for role in ("editor", "viewer", "inventory_manager", "demo"):
            with self.assertRaises(PermissionError):
                record(role)
        for value in ("", None, "<bad>", "a" * 81):
            with self.assertRaises(ValueError):
                record("admin", value)
        record("reviewer")
        with self.assertRaises(ValueError):
            record("admin")
        record("admin", "DEP-2")
        self.db.execute(
            "UPDATE versions SET expires_on='2000-01-01' WHERE id=?", (number,)
        )
        result = app.api(self.db, "review", {"id": number}, "viewer", "viewer")
        self.assertEqual(
            [x["reference"] for x in result["evidence"]], ["DEP-1", "DEP-2"]
        )
        self.assertTrue(result["expired"])
        self.assertEqual(app.fetch(self.db)[1], number)
        self.assertEqual(
            self.db.execute(
                "SELECT COUNT(*) FROM events WHERE action='deployment-reference'"
            ).fetchone()[0],
            2,
        )

    def test_collection_history_is_bounded_and_scoped(self):
        app.api(self.db, "save_equipment", CARD, "ops", "admin")
        for _ in range(24):
            identity.event(self.db, "svc-fw", "collection-created", CARD["id"])
        identity.event(self.db, "svc-fw", "collection-pending", CARD["id"])
        identity.event(self.db, "svc-fw", "collection-unchanged", "other")
        history = app.api(
            self.db, "equipment_history", {"id": CARD["id"]}, "reader", "viewer"
        )
        rows = history["collections"]
        self.assertEqual(len(rows), 20)
        self.assertEqual(rows[0]["action"], "collection-pending")
        self.assertTrue(all(item["age_seconds"] >= 0 for item in rows))
        self.assertNotIn("svc-fw", str(rows))

    def test_admin_review_only(self):
        identity.provision(self.db, "operator", "viewer", "ldap")
        for role in (*identity.ROLES, "demo"):
            with self.subTest(role=role):
                if role == "admin":
                    result = app.api(
                        self.db, "access_review", {"days": 30}, "admin", role
                    )
                    self.assertEqual(result["accounts"][0]["name"], "operator")
                    self.assertNotIn("password", str(result))
                else:
                    with self.assertRaises(PermissionError):
                        app.api(self.db, "access_review", {"days": 30}, "any", role)
