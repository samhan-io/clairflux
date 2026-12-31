# SPDX-License-Identifier: GPL-3.0-only
"""Vérifier l'exception iRule sur les deux collecteurs BIG-IP."""

import json
import unittest
from pathlib import Path

from connectors import bigip, bigip_tls

BODY = (
    (Path(__file__).parent / "examples/clairflux-tls.tcl")
    .read_bytes()
    .decode("utf-8")
    .replace("\r\n", "\n")
)


class Fixture:
    device = "F5-LAB"
    secret = "sample"

    def __init__(self):
        self.calls = []
        self.virtual = {
            "fullPath": "/Common/web",
            "enabled": True,
            "rules": ["/Common/clairflux-tls"],
            "destination": "/Common/192.0.2.10:443",
            "mask": "255.255.255.255",
            "ipProtocol": "tcp",
            "translateAddress": "enabled",
            "translatePort": "enabled",
            "pool": "/Common/web-pool",
        }
        self.rule = {"fullPath": "/Common/clairflux-tls", "apiAnonymous": BODY}

    def request(self, method, uri, *, headers):
        assert method == "GET" and headers == {"X-F5-Auth-Token": self.secret}
        self.calls.append(uri)
        path, _, query = uri.partition("?")
        if path == "/mgmt/tm/ltm/virtual/~Common~web":
            result = self.virtual
        elif path == "/mgmt/tm/ltm/rule/~Common~clairflux-tls":
            assert query == "$select=fullPath,apiAnonymous"
            result = self.rule
        elif path in (
            "/mgmt/tm/ltm/pool/~Common~web-pool/members",
            "/mgmt/tm/ltm/virtual/~Common~web/profiles",
            "/mgmt/tm/ltm/profile/client-ssl",
            "/mgmt/tm/ltm/profile/server-ssl",
        ):
            result = {"items": []}
        else:
            raise AssertionError("Requête inattendue.")
        return json.dumps(result)

    def vip(self):
        return bigip.fetch(self, {"virtuals": ["/Common/web"]})

    def ssl(self):
        return bigip_tls.fetch(self, "/Common/web", "web.example")


class TelemetryRuleTests(unittest.TestCase):
    def test_exact_body_accepted_by_both_collectors(self):
        fixture = Fixture()
        self.assertEqual(fixture.vip()["virtuals"][0]["vip"], "192.0.2.10")
        self.assertEqual(fixture.ssl()[0]["client"]["enabled"], False)
        self.assertEqual(sum("/ltm/rule/" in uri for uri in fixture.calls), 2)

    def test_crlf_and_one_missing_final_newline(self):
        fixture = Fixture()
        fixture.rule["apiAnonymous"] = BODY.removesuffix("\n").replace("\n", "\r\n")
        self.assertEqual(fixture.vip()["virtuals"][0]["id"], "/Common/web")

    def test_same_name_changed_or_unreadable_body_rejected(self):
        for update in (
            {"apiAnonymous": BODY + "\nwhen CLIENT_ACCEPTED { reject }\n"},
            {"apiAnonymous": BODY.replace("local0.", "local1.", 1)},
            {"apiAnonymous": ""},
            {"apiAnonymous": None},
            {"fullPath": "/Tenant/clairflux-tls"},
            {"code": 403},
        ):
            for operation in ("vip", "ssl"):
                with self.subTest(operation=operation, update=update.keys()):
                    fixture = Fixture()
                    fixture.rule.update(update)
                    with self.assertRaises(ValueError):
                        getattr(fixture, operation)()
                    self.assertEqual(len(fixture.calls), 2)

    def test_other_or_additional_rule_and_policy_rejected_without_get(self):
        for config in (
            {"rules": ["/Tenant/clairflux-tls"]},
            {"rules": ["/Common/clairflux-tls", "/Common/other"]},
            {"rules": ["/Common/clairflux-tls"] * 2},
            {"rules": ""},
            {"policies": ["/Common/policy"]},
        ):
            for operation in ("vip", "ssl"):
                with self.subTest(operation=operation, config=config):
                    fixture = Fixture()
                    fixture.virtual.update(config)
                    with self.assertRaises(ValueError):
                        getattr(fixture, operation)()
                    self.assertEqual(len(fixture.calls), 1)

    def test_no_rule_no_additional_http_call(self):
        for config in ({}, {"rules": []}, {"rules": None}):
            fixture = Fixture()
            del fixture.virtual["rules"]
            fixture.virtual.update(config)
            self.assertTrue(fixture.vip()["virtuals"])
            self.assertFalse(fixture.ssl()[0]["server"]["enabled"])
            self.assertFalse(any("/ltm/rule/" in uri for uri in fixture.calls))
