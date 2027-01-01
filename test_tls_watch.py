# SPDX-License-Identifier: GPL-3.0-only
"""Collecte continue BIG-IP et carte sur une base serveur temporaire."""

import json
import sqlite3
import unittest
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

import app
import equipment
import tls_watch
from test_equipment import CARD

QUERY = {
    "base": 1,
    "device": "ADC-01",
    "src": "10.90.0.5",
    "src_port": 51234,
    "dst": "192.0.2.200",
    "port": 443,
    "proto": "tcp",
}
FRONT = "10.90.0.5:51234 -> 192.0.2.200:443"
BACK = "10.91.0.8:8443 -> 10.91.0.1:48900"


def failure(pair=FRONT):
    return f"01260013:4: SSL Handshake failed for TCP {pair}"


def signal(kind="verify_server", code=10):
    event = {
        "bind": "SERVER_CONNECTED",
        "verify_server": "SERVERSSL_SERVERCERT",
        "verify_client": "CLIENTSSL_CLIENTCERT",
    }[kind]
    back = "- 0 - 0" if kind == "verify_client" else "10.91.0.1 48900 10.91.0.8 8443"
    return f"Rule /Common/clairflux-tls <{event}>: CF_TLS1 {int(datetime.now(UTC).timestamp())} {kind} 10.90.0.5 51234 192.0.2.200 443 {back} {code}"


def log(*messages):
    now = datetime.now(UTC).replace(microsecond=0).isoformat()
    return "".join(f"{now} lb01 warning tmm[13]: {msg}\n" for msg in messages)


def setup_lab(path):
    with closing(sqlite3.connect(":memory:")) as fixture:
        app.init(fixture)
        state = app.api(fixture, "state", {})
    with closing(app.connect(path)) as db, db:
        app.init(db, False)
        db.execute(
            "UPDATE versions SET topology=?,rules=?",
            (json.dumps(state["topology"]), json.dumps(state["rules"])),
        )
        db.execute("INSERT INTO accounts VALUES('svc-tls','editor','local','test')")
        equipment.save(
            db, dict(CARD, id="ADC-01", technology="f5-bigip-ltm", context=""), "admin"
        )
    return SimpleNamespace(
        db=path,
        account="svc-tls",
        base=1,
        equipment="ADC-01",
        revision=1,
        expected_origin="https://fw.example.org:443",
        ca_file=None,
        timezone="UTC",
        hostname="lb01",
        syslog=path.with_suffix(".log"),
    )


class WatchTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.args = setup_lab(Path(tmp.name) / "test.sqlite")
        self.db = app.connect(self.args.db)
        self.addCleanup(self.db.close)

    def poll(self, lines):
        self.args.syslog.write_bytes(lines.encode())
        return tls_watch.poll(self.args)

    def feed(self):
        return app.api(self.db, "tls_events", {"base": 1}, "user", "viewer")["items"]

    def trace(self, **kwargs):
        return app.api(self.db, "trace", dict(QUERY, **kwargs))["hops"][-1]

    def test_file_rotation_and_dedup(self):
        data = log(failure())
        self.assertEqual(self.poll(data[:-1]), 0)
        self.assertEqual(
            self.poll(data + log("raw secret") + data.replace("lb01", "lb02")), 1
        )
        self.assertEqual(self.poll(data), 0)
        self.assertNotIn("raw secret", "".join(self.db.iterdump()))
        self.assertEqual(self.trace()["tls"]["blocked_at"], "client")
        self.assertNotIn("tls", self.trace(src_port=51235))
        self.assertFalse(self.trace(tls_sni="other.test")["tls"]["blocked_at"])
        self.args.syslog.rename(self.args.syslog.with_suffix(".old"))
        self.assertEqual(self.poll(log(signal("verify_client"))), 1)
        self.assertIn("client mTLS", self.feed()[0]["reason"])

    def test_rotation_reused_snat_under_load(self):
        # Des milliers de clients partagent le même tuple côté serveur.
        # Le fichier suivant ne doit pas faire oublier les autres candidats.
        data = log(
            *(signal("bind", 0).replace("51234", str(p)) for p in range(30000, 33000))
        )
        self.assertEqual(self.poll(data), 3000)
        self.args.syslog.rename(self.args.syslog.with_suffix(".old"))
        self.assertEqual(self.poll(log(signal(), failure(BACK))), 2)
        (event,) = self.feed()
        self.assertTrue(event["ambiguous"])
        self.assertFalse(event["side"])
        self.assertNotIn("tls", self.trace())

    def test_signal_window_and_conflicting_codes(self):
        self.poll(log(signal(), signal(code=23), signal(code=18), failure(BACK)))
        self.assertIn("contradictoires", self.feed()[0]["reason"])
        with self.db:
            self.db.execute("""UPDATE tls_events SET stamp=(
                                 SELECT stamp FROM tls_events
                                 WHERE json_extract(payload,'$.front') IS NULL
                               )-10
                               WHERE json_extract(payload,'$.front') IS NOT NULL""")
        self.assertEqual(self.feed()[0]["side"], "server")
        with self.db:
            self.db.execute("""UPDATE tls_events SET stamp=stamp-1
                               WHERE json_extract(payload,'$.front') IS NOT NULL""")
        self.assertFalse(self.feed()[0]["side"])

    def test_api_snat(self):
        self.args.syslog = None
        with patch("tls_watch.Client") as client:
            client.return_value.request.return_value = json.dumps(
                {
                    "kind": "tm:sys:log:logstats",
                    "apiRawValues": {
                        "apiAnonymous": log(signal("bind", 0), signal(), failure(BACK))
                    },
                }
            )
            self.assertEqual(tls_watch.poll(self.args), 3)
        event = self.feed()[0]
        self.assertEqual(event["src"], QUERY["src"])
        hop = self.trace(tls_event=event["reference"])
        self.assertEqual(hop["tls"]["blocked_at"], "server")
        self.assertIn("expiré", hop["tls"]["event"]["reason"])
        self.assertEqual(hop["tls"]["member"], "10.91.0.8")
        with self.assertRaises(ValueError):
            self.trace(tls_event=event["reference"], src_port=1234)

    def test_insufficient_evidence(self):
        self.poll(log(signal()))
        self.assertFalse(self.feed())
        self.poll(
            log(
                failure(FRONT.replace(".5:", ".5%1:")),
                failure(BACK.replace("48900", "48901")),
            )
        )
        self.assertEqual([x["side"] for x in self.feed()], ["", ""])
        self.assertNotIn("tls", self.trace())

    def test_ambiguous(self):
        self.poll(
            log(
                failure(),
                failure(FRONT.split(" -> ")[1] + " -> " + FRONT.split(" -> ")[0]),
            )
        )
        self.assertTrue(self.trace()["tls"]["event"]["ambiguous"])
        self.assertEqual(
            self.trace(tls_event=self.feed()[0]["reference"])["tls"]["blocked_at"],
            "client",
        )
        self.poll(log(failure(BACK), signal(), signal().replace("51234", "41234")))
        server = next(x for x in self.feed() if x["port"] == 48900)
        self.assertTrue(server["ambiguous"])
        self.assertFalse(server["side"])

    def test_recheck_during_read(self):
        def changed(path):
            with self.db:
                self.db.execute("UPDATE equipment SET revision=revision+1")
            return log(failure()).splitlines()

        with (
            patch("tls_watch._file_lines", side_effect=changed),
            self.assertRaises(ValueError),
        ):
            tls_watch.poll(self.args)
        self.assertFalse(
            self.db.execute("SELECT 1 FROM events WHERE action='tls-events'").fetchone()
        )

    def test_correlated_evidence_requires_time_and_rule(self):
        old = signal().split()
        old[4] = str(int(old[4]) - 30)
        self.poll(
            log(
                failure(BACK), signal().replace("clairflux-tls", "other"), " ".join(old)
            )
        )
        self.assertFalse(self.feed()[0]["side"])
        self.assertNotIn("tls", self.trace())

    def test_expiry_roles_and_revision(self):
        self.poll(log(failure()))
        with self.assertRaises(PermissionError):
            app.api(self.db, "tls_events", {"base": 1})
        with self.db:
            self.db.execute("UPDATE tls_events SET stamp=stamp-301")
        self.assertFalse(self.feed())
        self.poll(log(failure()))
        with self.db:
            self.db.execute("UPDATE equipment SET revision=revision+1")
        self.assertFalse(self.feed())
        with self.assertRaises(ValueError):
            self.poll(log(failure()))
        self.args.account = "user"
        with self.assertRaises(PermissionError):
            self.poll(log(failure()))
