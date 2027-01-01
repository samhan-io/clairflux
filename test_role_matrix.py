# SPDX-License-Identifier: GPL-3.0-only
"""Matrice des opérations métier après authentification, sur base temporaire."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import app
import identity
from test_equipment import CARD
from test_tls_watch import setup_lab


class RoleMatrix(unittest.TestCase):
    def test_operations(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db = app.connect(setup_lab(Path(tmp.name) / "roles.sqlite").db)
        self.addCleanup(db.close)
        roles = {"viewer", "editor", "inventory_manager", "reviewer", "admin"}
        self.assertEqual(roles, set(identity.ROLES))
        proposal = {
            "base": 1,
            "kind": "topology",
            "note": "Test",
            "text": '{"devices":["lab"],"routes":[],"nat":[]}',
        }
        with db:
            pending = app.api(db, "propose", proposal, "author", "editor")
        target = {"id": "ADC-01"}
        operations = [
            ("equipment", {}, roles),
            ("equipment_history", target, roles),
            ("tls_events", {"base": 1}, roles),
            ("tls_config", target, {"admin"}),
            ("save_equipment", CARD, {"inventory_manager", "admin"}),
            ("propose", proposal, {"editor", "admin"}),
            (
                "decide",
                {"base": 1, "id": pending["id"], "status": "rejected"},
                {"reviewer", "admin"},
            ),
        ]
        for route, data, allowed in operations:
            for role in sorted(roles):
                with self.subTest(route=route, role=role):
                    # Chaque rôle retrouve la même demande en attente et le même registre.
                    db.execute("BEGIN")
                    try:
                        if role in allowed:
                            app.api(db, route, data, "operator", role)
                        else:
                            with self.assertRaises(PermissionError):
                                app.api(db, route, data, "operator", role)
                    finally:
                        db.rollback()
