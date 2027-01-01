# SPDX-License-Identifier: GPL-3.0-only
"""Tests HTTP sur bases temporaires et identité synthétique."""

import json
import secrets
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import identity
from app import ROOT, connect, create_app

ORIGIN = "https://policies.example.org"


class Service(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.file = Path(directory.name) / "test.sqlite"
        self.app = create_app(self.file, ORIGIN)
        self.app.testing = True
        self.client = self.app.test_client()
        self.password = secrets.token_urlsafe(24)

    def call(self, route, code=200, **body):
        response = self.client.post(
            "/api/" + route, base_url=ORIGIN, headers={"Origin": ORIGIN}, json=body
        )
        self.assertEqual(response.status_code, code, response.get_data(as_text=True))
        return response.get_json()

    def sign_in(self, name, role):
        with closing(connect(self.file)) as db, db:
            identity.provision(db, name, role, password=self.password)
        self.call("login", username=name, password=self.password)
        self.assertEqual(self.call("session"), {"user": name, "role": role})

    def test_auth_and_origin(self):
        self.call("state", 401)
        self.assertIsNone(self.call("session")["user"])
        self.assertEqual(
            self.client.post("/api/session", base_url=ORIGIN, json={}).status_code, 403
        )
        with self.assertRaises(ValueError):
            create_app(self.file, "http://127.0.0.1:8765", True)
        with self.assertRaises(ValueError):
            create_app(self.file, "http://policies.example.org")
        self.sign_in("lecteur", "viewer")
        self.assertEqual(self.call("state")["rules"], [])
        self.call("propose", 403, role="admin")
        self.call("decide", 403)
        self.call("logout")
        self.call("state", 401)

    def test_permissions_and_version_conflict(self):
        self.sign_in("camille", "admin")
        text = (ROOT / "examples/rules.csv").read_text(encoding="utf-8-sig")
        change = self.call(
            "propose", base=1, note="CSV", kind="csv", text=text, device=""
        )["id"]
        self.call("decide", 403, id=change, status="accepted", base=1)
        self.sign_in("alex", "reviewer")
        self.call("propose", 403)
        self.call("decide", id=change, status="accepted", base=1)
        self.call("decide", 400, id=change, status="accepted", base=1)
        state = self.call("state")
        self.assertEqual(state["report"]["summary"]["rule_count"], 2)
        self.assertEqual(state["history"][0]["author"], "camille")
        self.assertEqual(state["history"][0]["decider"], "alex")
        self.assertEqual(state["report"]["version"], change)

    def test_topology_versioned(self):
        self.sign_in("alice", "editor")
        self.call("decide", 403)
        rules = (ROOT / "demo.json").read_text(encoding="utf-8-sig")
        req = self.call("propose", base=1, kind="json", text=rules, note="Ajout")
        self.sign_in("bob", "reviewer")
        self.call("decide", id=req["id"], base=1, status="accepted")
        self.sign_in("alice", "editor")
        topology = (ROOT / "examples/topology.json").read_text(encoding="utf-8-sig")
        topo = self.call(
            "propose", base=req["id"], kind="topology", text=topology, note="Routage"
        )
        review = self.call("review", id=topo["id"])
        self.assertEqual(review["diff"], [])
        self.assertNotEqual(review["previous_topology"], review["topology"])
        self.sign_in("bob", "reviewer")
        self.call("decide", base=req["id"], id=topo["id"], status="accepted")
        result = self.call(
            "trace",
            base=topo["id"],
            device="FW-PAR-01",
            src="10.10.1.5",
            dst="10.20.0.10",
            proto="tcp",
            port="443",
        )
        self.assertEqual(result["status"], "delivered")
        self.assertEqual(len(result["hops"]), 2)

    def test_connectors(self):
        self.sign_in("alice", "editor")
        for path in (ROOT / "fixtures/vendors").iterdir():
            with self.subTest(path=path):
                req = self.call(
                    "propose",
                    base=1,
                    kind=path.stem,
                    text=path.read_text(encoding="utf-8-sig"),
                    note="Test",
                    device="lab",
                )
                self.assertTrue(self.call("review", id=req["id"])["rules"])

    def test_checkpoint_dictionary_import(self):
        self.sign_in("alice", "editor")
        request = self.call(
            "propose",
            base=1,
            kind="checkpoint",
            device="lab",
            note="Dictionnaire",
            text=(ROOT / "examples/checkpoint-dictionary.json").read_text(
                encoding="utf-8"
            ),
        )
        rows = self.call("review", id=request["id"])["rules"]
        self.assertEqual(len(rows), 4)
        self.assertEqual({row["origin"]["ref"] for row in rows}, {"r1"})

    def test_ldaps_and_revocation(self):
        with closing(connect(self.file)) as db, db:
            identity.provision(db, "alice", "editor", "ldap")
        with (
            patch.dict(
                "os.environ",
                {
                    "LDAP_HOST": "directory.example.org",
                    "LDAP_IDENTITY": "{user}@example.org",
                },
            ),
            patch("identity.Connection") as conn,
        ):
            conn.return_value.bind.return_value = True
            self.call("login", username="Alice", password=self.password)
            self.assertEqual(conn.call_args.kwargs["user"], "alice@example.org")
            self.assertTrue(conn.call_args.args[0].ssl)
            self.assertEqual(self.call("session")["role"], "editor")
        with closing(connect(self.file)) as db, db:
            identity.provision(db, "alice", "disabled")
        self.call("state", 401)

    def test_expiry_and_throttle(self):
        self.sign_in("temp", "viewer")
        with closing(connect(self.file)) as db, db:
            db.execute("UPDATE sessions SET expires=0")
        self.call("state", 401)
        for _ in range(6):
            self.call("login", 401, username="temp", password="")
        self.call("login", 429, username="temp", password=self.password)

    def test_invalid_requests(self):
        self.sign_in("eve", "editor")
        self.call(
            "propose",
            400,
            base=1,
            kind="topology",
            text=json.dumps({"devices": ["x"], "unexpected": 1}),
            note="x",
        )
        self.call("propose", 413, text="x" * 2_000_000)
        self.assertEqual(len(self.call("state")["history"]), 1)
