# SPDX-License-Identifier: GPL-3.0-only
"""Intégration des six clients avec un serveur TLS éphémère limité à localhost."""

import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
from pathlib import Path
from threading import Thread
from unittest.mock import patch
from urllib.parse import urlsplit

import app
import collect
import connectors
import equipment
import identity
import test_api_checkpoint as cp
import test_api_fortigate as fg
import test_api_panos as pan
import test_api_stormshield as sns
from test_equipment import CARD

OPENSSL = shutil.which("openssl") or (
    "C:/Program Files/Git/usr/bin/openssl.exe"
    if Path("C:/Program Files/Git/usr/bin/openssl.exe").exists()
    else None
)


class Lab(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        fixture = self.server.fixture
        headers = self.headers
        body = self.rfile.read(int(headers.get("Content-Length", 0))) or None
        if path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/unexpected")
            self.end_headers()
            return
        if path.startswith("/subscriptions/"):
            assert headers["Authorization"] == "Bearer test"
            assert urlsplit(self.path).query == "api-version=2026-03-01"
            raw = json.dumps(fixture[path]).encode()
        elif path.startswith("/mgmt/tm/"):
            assert headers["X-F5-Auth-Token"] == "test"
            raw = json.dumps(fixture[path]).encode()
        elif isinstance(fixture, sns.Session):
            if path != "/auth/admin.html":
                assert headers.get("Cookie") == "sid=lab"
            raw = fixture.request(self.command, self.path, body=body)
        else:
            keys = {
                cp.Client: ["Content-Type", "X-chkp-sid"],
                fg.FixtureClient: ["Accept", "Authorization"],
                pan._Firewall: ["X-PAN-KEY"],
            }
            raw = fixture.request(
                self.command,
                self.path,
                {k: headers[k] for k in keys[type(fixture)] if k in headers},
                body,
            )
        self.send_response(200)
        if path == "/auth/admin.html":
            self.send_header("Set-Cookie", "sid=lab; Secure; HttpOnly; Path=/")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    do_POST = do_GET


@unittest.skipUnless(OPENSSL, "OpenSSL requis pour le certificat jetable")
class HttpsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.root = Path(folder.name)
        cls.ca = cls.root / "lab.crt"
        key = cls.root / "lab.key"
        subprocess.run(
            [
                OPENSSL,
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
                "-keyout",
                str(key),
                "-out",
                str(cls.ca),
            ],
            check=True,
            capture_output=True,
        )
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cls.ca, key)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Lab)
        cls.server.socket = ctx.wrap_socket(cls.server.socket, server_side=True)
        cls.origin = "https://127.0.0.1:" + str(cls.server.server_port)
        cls.addClassCleanup(cls.server.server_close)
        Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.addClassCleanup(cls.server.shutdown)

    def test_member_certificate(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes

        import tls_collect

        expected = x509.load_pem_x509_certificate(self.ca.read_bytes())
        pin = expected.fingerprint(hashes.SHA256()).hex()
        self.assertEqual(
            tls_collect.member_certificate(
                "127.0.0.1", self.server.server_port, "lab.test", pin
            ),
            expected,
        )
        with self.assertRaises(ValueError):
            tls_collect.member_certificate(
                "127.0.0.1", self.server.server_port, "lab.test", "0" * 64
            )

    def test_tls(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            connectors.Client(self.origin, "lab", "test").request("GET", "/redirect")
        with self.assertRaises(ValueError):
            connectors.Client(self.origin, "lab", "test", ca_file=self.ca).request(
                "GET", "/redirect"
            )
        for bad in (
            "http://example.org",
            "https://user@example.org",
            "https://example.org/path",
        ):
            with self.assertRaises(ValueError):
                connectors.Client(bad, "lab", "test")

    def test_static_routes_empty_vs_omitted(self):
        from unittest.mock import Mock

        from connectors import bigip

        client = Mock(device="adc")
        client.request.side_effect = [
            json.dumps(
                {
                    "fullPath": "/Common/web",
                    "enabled": True,
                    "destination": "/Common/192.0.2.1:443",
                    "mask": "255.255.255.255",
                    "ipProtocol": "tcp",
                    "translateAddress": "enabled",
                    "translatePort": "enabled",
                    "pool": "/Common/pool",
                }
            ),
            '{"items":[]}',
        ] * 2 + ['{"items":[]}']
        options = {"virtuals": ["/Common/web"]}
        self.assertIsNone(bigip.fetch(client, options)["routes"])
        self.assertEqual(bigip.fetch(client, {**options, "gateways": {}})["routes"], [])

    def test_cli_to_review(self):
        f5 = {
            "/mgmt/tm/ltm/virtual/~Common~web": {
                "fullPath": "/Common/web",
                "enabled": True,
                "destination": "/Common/192.0.2.1:443",
                "mask": "255.255.255.255",
                "ipProtocol": "tcp",
                "translateAddress": "enabled",
                "translatePort": "enabled",
                "pool": "/Common/pool",
            },
            "/mgmt/tm/ltm/pool/~Common~pool/members": {
                "items": [
                    {
                        "name": "web:8443",
                        "address": "10.0.0.9",
                        "session": "monitor-enabled",
                        "state": "up",
                    }
                ]
            },
            "/mgmt/tm/net/route": {"items": [{"network": "default", "gw": "10.0.0.1"}]},
        }
        arm = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/lab/providers/Microsoft.Network/firewallPolicies/edge"
        groups = arm + "/ruleCollectionGroups"
        rule = {
            "name": "web",
            "ruleType": "NetworkRule",
            "sourceAddresses": ["*"],
            "destinationAddresses": ["10.1.1.1"],
            "ipProtocols": ["TCP"],
            "destinationPorts": ["443"],
        }
        group = {
            "id": groups + "/lab",
            "properties": {
                "priority": 100,
                "provisioningState": "Succeeded",
                "ruleCollections": [
                    {
                        "priority": 200,
                        "ruleCollectionType": "FirewallPolicyFilterRuleCollection",
                        "action": {"type": "Allow"},
                        "rules": [rule],
                    }
                ],
            },
        }
        azure = {
            arm: {
                "etag": "v1",
                "properties": {
                    "ruleCollectionGroups": [{"id": group["id"]}],
                    "provisioningState": "Succeeded",
                },
            },
            groups: {"value": [group]},
        }
        self.server.fixture = azure
        for obj, key in [
            (azure[arm]["properties"], "basePolicy"),
            (azure[groups], "nextLink"),
            (rule, "sourceIpGroups"),
        ]:
            obj[key] = ["unsupported"]
            with self.assertRaises(ValueError):
                connectors.fetch(
                    "azure",
                    connectors.Client(self.origin, "azure", "test", ca_file=self.ca),
                    {"policy": arm},
                )
            del obj[key]
        cases = [
            ("azure", azure, {"policy": arm}),
            ("fortigate", fg.FixtureClient(), {}),
            ("panos", pan._Firewall(), pan.ZONES),
            ("checkpoint", cp.Client(cp.page()), {"layer": "Network"}),
            ("stormshield", sns.Session(sns.policy(sns.RULE)), {}),
            (
                "bigip",
                f5,
                {"virtuals": ["/Common/web"], "gateways": {"10.0.0.1": "fortigate"}},
            ),
        ]
        file = self.root / "server.sqlite"
        with closing(app.connect(file)) as db:
            app.init(db, False)
            identity.provision(db, "svc-api", "editor", password=os.urandom(24).hex())
            password = os.urandom(24).hex()
            identity.provision(db, "operator", "admin", password=password)
            db.commit()
            url = "http://127.0.0.1:8765"
            web = app.create_app(file, url).test_client()

            def post(route, data):
                return web.post(
                    "/api/" + route, base_url=url, headers={"Origin": url}, json=data
                )

            self.assertEqual(
                post(
                    "login", {"username": "operator", "password": password}
                ).status_code,
                200,
            )
            for kind, fixture, options in cases:
                with self.subTest(kind=kind):
                    self.server.fixture = fixture
                    cfg = self.root / "options.json"
                    cfg.write_text(json.dumps(options), encoding="utf-8")
                    args = [
                        "collect.py",
                        "--kind",
                        kind,
                        "--db",
                        str(file),
                        "--account",
                        "svc-api",
                        "--api",
                        self.origin,
                        "--ca-file",
                        str(self.ca),
                        "--options",
                        str(cfg),
                        "--username",
                        "reader",
                        "--device",
                        kind,
                    ]
                    with (
                        patch.object(sys, "argv", args),
                        patch.dict(
                            os.environ,
                            {
                                "CLAIRFLUX_API_SECRET": getattr(
                                    fixture, "secret", "test"
                                )
                            },
                        ),
                        redirect_stdout(StringIO()) as out,
                    ):
                        collect.main()
                    result = json.loads(out.getvalue())
                    self.assertEqual(result["status"], "created")
                    active, base = app.fetch(db)
                    self.assertFalse(any(row["device"] == kind for row in active))
                    # Vérifier la même projection via le serveur Web et un vrai
                    # transport HTTPS local. Seule la racine de confiance change.
                    cards = {
                        "fortigate": "fortinet-fortigate",
                        "panos": "palo-alto-panos",
                        "bigip": "f5-bigip-ltm",
                        "stormshield": "stormshield-sns",
                    }
                    if kind in cards:
                        with db:
                            equipment.save(
                                db,
                                dict(
                                    CARD,
                                    id=kind,
                                    host="127.0.0.1",
                                    port=self.server.server_port,
                                    context="",
                                    technology=cards[kind],
                                ),
                                "operator",
                            )
                        self.server.fixture = {
                            "bigip": f5,
                            "fortigate": fg.FixtureClient(),
                            "panos": pan._Firewall(),
                            "stormshield": sns.Session(sns.policy(sns.RULE)),
                        }[kind]
                        context = ssl.create_default_context(cafile=self.ca)
                        with patch("ssl.create_default_context", return_value=context):
                            response = post(
                                "device_collect",
                                {
                                    "id": kind,
                                    "revision": 1,
                                    "base": base,
                                    "origin": self.origin,
                                    "secret": getattr(fixture, "secret", "test"),
                                    "username": "reader",
                                    "options": options,
                                },
                            )
                        self.assertTrue(response.json.get("ok"), response.json)
                        self.assertIn("déjà en attente", str(response.json))
                    review = app.api(db, "review", result)
                    if kind == "bigip":
                        self.assertEqual(
                            review["topology"]["virtuals"][0]["members"][0]["port"],
                            8443,
                        )
                        self.assertEqual(
                            review["topology"]["routes"][0]["next_hop"], "fortigate"
                        )
                    else:
                        self.assertTrue(review["diff"])
                    with db:
                        app.api(
                            db,
                            "decide",
                            {"base": base, "id": result["id"], "status": "accepted"},
                            "review",
                            "reviewer",
                        )
