# SPDX-License-Identifier: GPL-3.0-only
"""Tests des actions API des fiches avec les réponses synthétiques des pilotes."""

import json
import unittest
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

import device_drivers as drivers
import test_api_bigip as f5
import test_api_fortigate as fg
import test_api_panos as pan
import test_api_stormshield as sns


class DeviceActionsTests(unittest.TestCase):
    def test_bigip(self):
        client = Mock(secret="fixture")
        client.request.return_value = json.dumps(
            {
                "items": [{"fullPath": "/Common/example"}],
                "nextLink": "https://unused.invalid",
            }
        )
        drivers.probe(client, "bigip", {})
        client.request.assert_called_once_with(
            "GET",
            "/mgmt/tm/ltm/virtual?$top=1&$select=fullPath",
            headers={"X-F5-Auth-Token": "fixture"},
        )
        client.request.return_value = b'{"code":403,"items":[]}'
        with self.assertRaises(ValueError):
            drivers.probe(client, "bigip", {})
        drivers.probe(f5.Fixture(), "bigip", {"virtuals": ["/Tenant/web"]})
        drivers.probe(f5.Fixture(), "bigip", {"route_domain": 12})
        with self.assertRaisesRegex(ValueError, "Route Domain"):
            drivers.probe(f5.Fixture(), "bigip", {"route_domain": 99})

    def test_fortigate(self):
        client = Mock(secret="fixture")
        client.request.return_value = json.dumps(
            fg.page([fg.policy(7)], vdom="root", limit_reached=True)
        )
        drivers.probe(client, "fortigate", {})
        client.request.assert_called_once_with(
            "GET",
            "/api/v2/cmdb/firewall/policy?vdom=root&start=0&count=1",
            headers={"Accept": "application/json", "Authorization": "Bearer fixture"},
        )
        with self.assertRaisesRegex(ValueError, "VDOM"):
            drivers.probe(client, "fortigate", {"vdom": "tenant"})

    def test_panos(self):
        client = Mock(secret="fixture")
        client.request.return_value = pan._response('<entry name="vsys2"/>')
        options = {"vsys": "vsys2", "target": "serial"}
        drivers.probe(client, "panos", options)
        method, path = client.request.call_args.args
        self.assertEqual(method, "GET")
        self.assertEqual(
            parse_qs(urlsplit(path).query),
            {
                "type": ["config"],
                "action": ["show"],
                "xpath": ["/config/devices/entry/vsys/entry[@name='vsys2']"],
                "target": ["serial"],
            },
        )
        self.assertEqual(
            client.request.call_args.kwargs["headers"], {"X-PAN-KEY": "fixture"}
        )
        self.assertIn("target", options)
        with self.assertRaisesRegex(ValueError, "introuvable"):
            drivers.probe(client, "panos", {})

    def test_sns_logout(self):
        for slot in ("10", "0"):
            client = sns.Session(None)
            client.responses = iter(
                [
                    b'<nws msg="AUTH_SUCCESS"/>',
                    b'<nws code="100"><sessionid>test</sessionid></nws>',
                    sns.slot(slot),
                ]
            )
            if slot == "0":
                with self.assertRaisesRegex(ValueError, "slot actif"):
                    drivers.probe(client, "stormshield", {})
            else:
                drivers.probe(client, "stormshield", {})
            self.assertEqual(len(client.calls), 4)
            self.assertEqual(
                client.calls[-1], ("GET", "/api/auth/logout?sessionid=test", None)
            )
        client = sns.Session(None)
        client.responses = iter([b'<nws msg="denied"/>'])
        with self.assertRaisesRegex(ValueError, "authentification"):
            drivers.probe(client, "stormshield", {})
        self.assertEqual(len(client.calls), 1)

    def test_fetch(self):
        client = f5.Fixture()
        self.assertEqual(
            drivers.fetch(client, "bigip", client.options), f5.Fixture().fetch()
        )
        for kind, source, options in (
            ("fortigate", fg.FixtureClient(), {}),
            ("panos", pan._Firewall(), pan.ZONES),
            ("stormshield", sns.Session(sns.policy(sns.RULE)), {}),
        ):
            with self.subTest(kind=kind):
                rows = drivers.fetch(source, kind, options)
                self.assertTrue(rows)
                self.assertEqual({r["device"] for r in rows}, {source.device})

    def test_reject_unknown_before_network(self):
        client = Mock(secret="fixture")
        for action in (drivers.probe, drivers.fetch):
            for kind, options in (
                ("azure", {}),
                ("panos", {"vsys": "bad'"}),
                ("fortigate", {"vdom": "*"}),
                ("bigip", {"virtuals": ["/Common/../web"]}),
                ("stormshield", {"family": "invalid"}),
            ):
                with self.assertRaises(ValueError):
                    action(client, kind, options)
        client.request.assert_not_called()
