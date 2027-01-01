# SPDX-License-Identifier: GPL-3.0-only
"""Séparer le relevé de configuration, le certificat du membre et l’échec réseau."""

import json
import sqlite3
import unittest
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

import app
import equipment
import tls_collect
import tls_diagnostic as tls
from connectors import bigip_tls
from test_equipment import CARD


class Fixture:
    secret = "fixture"

    def __init__(self):
        self.calls = []
        self.rows = {
            "ltm/virtual/~Common~web": {
                "enabled": True,
                "fullPath": "/Common/web",
                "destination": "/Common/192.0.2.200:443",
                "pool": "web-pool",
            },
            "ltm/virtual/~Common~web/profiles": {
                "items": [
                    {"fullPath": "/Common/front", "context": "clientside"},
                    {"fullPath": "/Common/back", "context": "serverside"},
                ]
            },
            "ltm/profile/client-ssl": {
                "items": [
                    {
                        "fullPath": "/Common/front",
                        "serverName": "vip.test",
                        "certKeyChain": [
                            {"cert": "/Common/site.crt", "key": "sensitive"}
                        ],
                    }
                ]
            },
            "ltm/profile/server-ssl": {
                "items": [
                    {
                        "fullPath": "/Common/back",
                        "serverName": "internal.test",
                        "peerCertMode": "require",
                        "expireCertResponseControl": "drop",
                        "cert": "not-peer.crt",
                    }
                ]
            },
            "sys/file/ssl-cert/~Common~site.crt": {
                "fullPath": "/Common/site.crt",
                "expirationDate": 1700000000,
            },
        }

    def request(self, method, path, headers):
        self.calls.append(path)
        assert method == "GET" and headers == {"X-F5-Auth-Token": "fixture"}
        return json.dumps(
            self.rows[path.removeprefix("/mgmt/tm/").split("?")[0]]
        ).encode()


class TLS(unittest.TestCase):
    def test_native(self):
        client = Fixture()
        legs, _ = bigip_tls.fetch(client, "/Common/web", "vip.test")
        self.assertEqual(legs["server"]["validation"], "strict")
        self.assertEqual(legs["server"]["cert"], "")
        self.assertNotIn("sensitive", str(legs))
        self.assertTrue(legs["client"]["expires_at"].startswith("2023"))
        client.rows["ltm/profile/client-ssl"]["items"][0]["certKeyChain"].append(
            {"cert": "/Common/other"}
        )
        self.assertEqual(
            bigip_tls.fetch(client, "/Common/web", "vip.test")[0]["client"]["cert"], ""
        )
        client.rows["ltm/virtual/~Common~web"]["rules"] = ["/Common/irule"]
        with self.assertRaises(ValueError):
            bigip_tls.fetch(client, "/Common/web", "vip.test")

    def test_evidence(self):
        now = datetime.now(UTC)
        row = tls.demo("backend.test", now)[0]
        self.assertEqual(tls.diagnose(row, now)["blocked_at"], "server")
        self.assertEqual(
            tls.diagnose(row, now + timedelta(minutes=6))["status"], "unknown"
        )
        self.assertEqual(
            tls.diagnose(row, now - timedelta(seconds=1))["status"], "unknown"
        )
        row["server"].update(handshake="unknown", alert="", validation="ignore")
        self.assertEqual(tls.diagnose(row, now)["status"], "risk")
        with self.assertRaises(ValueError):
            tls.normalize(dict(row, src="", src_port=0))

    def test_collection_and_branch(self):
        with (
            TemporaryDirectory() as tmp,
            closing(sqlite3.connect(":memory:")) as fixture,
        ):
            app.init(fixture)
            state = app.api(fixture, "state", {})
            topo = state["topology"]
            v = next(v for v in topo["virtuals"] if v["device"] == "ADC-01")
            v["id"] = "/Common/web"
            path = Path(tmp) / "db.sqlite"
            with closing(app.connect(path)) as db, db:
                app.init(db, False)
                db.execute(
                    "UPDATE versions SET topology=?,rules=?",
                    (json.dumps(topo), json.dumps(state["rules"])),
                )
                db.execute(
                    "INSERT INTO accounts VALUES('svc-tls','editor','local','test')"
                )
                equipment.save(
                    db,
                    dict(CARD, id="ADC-01", technology="f5-bigip-ltm", context=""),
                    "admin",
                )
            args = SimpleNamespace(
                db=path,
                account="svc-tls",
                base=1,
                equipment="ADC-01",
                revision=1,
                expected_origin="https://fw.example.org:443",
                member="10.91.0.8",
                member_port=8443,
                virtual="/Common/web",
                sni="vip.test",
                ca_file=None,
                member_pem=None,
                probe_sha256=None,
            )
            with patch("tls_collect.Client", return_value=Fixture()):
                tls_collect.native(args)
            query = {
                "base": 1,
                "src": "10.90.0.5",
                "dst": "192.0.2.200",
                "port": 443,
                "proto": "tcp",
                "tls_sni": "vip.test",
                "src_port": 51234,
                "device": "",
            }
            with closing(app.connect(path)) as db:

                def trace(**kwargs):
                    return app.api(db, "trace", dict(query, **kwargs))["hops"][-1]

                self.assertEqual(trace()["tls"]["status"], "risk")
                row = tls.demo("vip.test", datetime.now(UTC))[0]
                tls_collect.store(path, "svc-tls", 1, row)
                self.assertEqual(trace()["tls"]["blocked_at"], "client")
                with self.assertRaises(ValueError):
                    tls_collect.store(
                        path,
                        "svc-tls",
                        1,
                        dict(row, observed_at="2025-01-01T10:00:00Z"),
                    )
                self.assertEqual(trace(src_port=51235)["tls"]["status"], "risk")
                self.assertNotIn("tls", trace(tls_sni="other.test"))
                with self.assertRaises(PermissionError):
                    tls_collect.store(path, "viewer", 1, row)
                with self.assertRaises(ValueError):
                    tls_collect.store(path, "svc-tls", 2, row)
                with self.assertRaises(ValueError):
                    tls_collect.store(path, "svc-tls", 1, dict(row, member="192.0.2.1"))
