# SPDX-License-Identifier: GPL-3.0-only
"""Séparation console/Web et révocation pendant une authentification."""

import secrets
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import app
import collect
import identity


class ServiceIdentityTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "server.sqlite"
        self.origin = "https://policies.example.org"
        self.client = app.create_app(self.path, self.origin).test_client()
        self.password = secrets.token_urlsafe(24)

    def call(self, route, expected, **body):
        response = self.client.post(
            "/api/" + route,
            base_url=self.origin,
            headers={"Origin": self.origin},
            json=body,
        )
        self.assertEqual(response.status_code, expected)
        return response.get_json()

    def provision(self, name, role, provider="local"):
        with closing(app.connect(self.path)) as db, db:
            identity.provision(db, name, role, provider, self.password)

    def test_collection_only_and_legacy_cookie(self):
        self.provision("Svc-Test", "editor")
        self.call("login", 401, username="SVC-TEST", password=self.password)
        token = secrets.token_urlsafe(32)
        with closing(app.connect(self.path)) as db, db:
            self.assertEqual(
                db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0], 0
            )
            db.execute(
                "INSERT INTO sessions VALUES(?,?,unixepoch()+3600)",
                (identity.digest(token), "svc-test"),
            )
        self.client.set_cookie(
            "__Host-clairflux", token, domain="policies.example.org", secure=True
        )
        self.call("state", 401)
        text = collect.read_export(app.ROOT / "fixtures/vendors/fortigate.conf")
        args = (self.path, "svc-test", "fortigate", "lab", text)
        self.assertEqual(collect.submit(*args)["status"], "created")
        self.provision("svc-test", "disabled")
        with self.assertRaises(PermissionError):
            collect.submit(*args)

    def test_human_editor_cannot_collect_and_password_rotation_revokes(self):
        self.provision("human", "editor")
        self.call("login", 200, username="human", password=self.password)
        self.call("state", 200)
        with closing(app.connect(self.path)) as db, self.assertRaises(PermissionError):
            collect._authorize(db, "human")
        self.password = secrets.token_urlsafe(24)
        self.provision("human", "editor")
        self.call("state", 401)
        self.call("login", 200, username="human", password=self.password)

    def test_reactivation_during_bind_requires_new_login(self):
        self.provision("alice", "viewer", "ldap")

        def reprovision(*_):
            # Deux transactions distinctes pendant le bind externe.
            self.provision("alice", "disabled")
            self.provision("alice", "viewer", "ldap")
            return True

        with patch("identity.ldap_bind", side_effect=reprovision):
            self.call("login", 401, username="alice", password=self.password)
        self.call("state", 401)
        with patch("identity.ldap_bind", return_value=True):
            self.call("login", 200, username="alice", password=self.password)
        self.call("state", 200)
