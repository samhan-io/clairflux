# SPDX-License-Identifier: GPL-3.0-only
"""Séparer les configurations des routes, avec réponses constructeur synthétiques."""

import unittest
from unittest.mock import Mock

import test_api_bigip as f5
import test_api_fortigate as fg
import test_api_panos as pan
import test_api_stormshield as sns
import test_fortiroutes as fortiroutes
import test_panroutes as panroutes
import test_snsroutes as snsroutes
from device_reads import read, validate

GATEWAYS = {"192.0.2.1": "R1"}


class DeviceReadsTests(unittest.TestCase):
    def test_device_configs(self):
        for kind, client, options, expected in (
            ("fortigate", fg.FixtureClient(), {}, {"vdom": "root"}),
            ("panos", pan._Firewall(), pan.ZONES, {"pan_options": pan.ZONES}),
            ("stormshield", sns.Session(sns.policy(sns.RULE)), {}, {}),
        ):
            with self.subTest(kind=kind):
                rules, kwargs = read(client, kind, "config", options)
                self.assertTrue(rules)
                self.assertEqual(kwargs, expected)
                self.assertEqual({row["device"] for row in rules}, {client.device})

    def test_bigip_independent_reads(self):
        fixture = f5.Fixture()
        config = {k: v for k, v in fixture.options.items() if k != "gateways"}
        routes = {k: v for k, v in fixture.options.items() if k != "virtuals"}
        del fixture.responses["net/route"]
        result, kwargs = read(fixture, "bigip", "config", config)
        self.assertIsNone(result["routes"])
        self.assertEqual(len(result["virtuals"]), 1)
        self.assertTrue(kwargs["ltm"])
        fixture = f5.Fixture()
        del fixture.responses["ltm/virtual/~Tenant~web"]
        result, kwargs = read(fixture, "bigip", "routes", routes)
        self.assertEqual(result["virtuals"], [])
        self.assertEqual(result["profile"]["route_domain"], 12)
        self.assertEqual(kwargs, {"ltm": True, "domains": routes["domains"]})
        self.assertEqual(result["routes"], f5.Fixture().fetch()["routes"])

    def test_bigip_static_only(self):
        client = f5.Fixture()
        client.responses = {
            "net/route": {"items": [{"network": "default", "gw": "192.0.2.1"}]}
        }
        result, kwargs = read(client, "bigip", "routes", {"gateways": GATEWAYS})
        self.assertEqual(
            result["routes"],
            [
                {
                    "device": client.device,
                    "prefix": "0.0.0.0/0",
                    "protocol": "static",
                    "next_hop": "R1",
                }
            ],
        )
        self.assertTrue(kwargs["ltm"])
        client.responses["net/route"]["items"] = []
        with self.assertRaises(ValueError):
            read(client, "bigip", "routes", {"gateways": GATEWAYS})

    def test_route_drivers(self):
        fg_client = fortiroutes.Firewall(
            ipv4=fortiroutes.reply(4, [fortiroutes.route()])
        )
        pan_client = Mock(device="FW", secret="unit-test")
        pan_client.request.return_value = f'<response status="success"><result><flags>flags: A</flags>{panroutes.entry()}</result></response>'.encode()
        sns_client = snsroutes.session(snsroutes.reply(snsroutes.IPV4))
        for kind, client, extra, kwargs in (
            (
                "fortigate",
                fg_client,
                {},
                {"route_driver": "fortiroutes", "vdom": "root"},
            ),
            (
                "panos",
                pan_client,
                {"virtual_router": "default"},
                {"route_driver": "panroutes", "virtual_router": "default"},
            ),
            ("stormshield", sns_client, {}, {"route_driver": "snsroutes"}),
        ):
            with self.subTest(kind=kind):
                rows, result = read(
                    client, kind, "routes", {"gateways": GATEWAYS, **extra}
                )
                self.assertEqual(result, kwargs)
                self.assertEqual(rows[0]["next_hop"], "R1")
                self.assertEqual(rows[0]["device"], client.device)

    def test_options_do_not_mutate_input(self):
        opts = {}
        self.assertEqual(validate("fortigate", "config", opts, "dmz"), {"vdom": "dmz"})
        self.assertEqual(validate("panos", "config", opts, "vsys3"), {"vsys": "vsys3"})
        self.assertFalse(opts)
        for kind, options in (
            ("fortigate", {"vdom": "prod"}),
            ("panos", {"vsys": "prod"}),
            ("bigip", {"virtuals": ["/Common/web"]}),
        ):
            with self.assertRaises(ValueError):
                validate(kind, "config", options, "dmz")

    def test_reject_without_echoing_malformed_value(self):
        with self.assertRaises(ValueError) as error:
            validate("bigip", "routes", {"gateways": {"private-value": "R1"}}, "")
        self.assertNotIn("private-value", str(error.exception))

    def test_reject_unknown_fields_and_secrets_before_connection(self):
        client = Mock(device="FW")
        for kind, scope, options in (
            (
                "panos",
                "routes",
                {"virtual_router": "vr", "gateways": {}, "target": "123"},
            ),
            ("panos", "config", {"target": "123"}),
            ("fortigate", "config", {"api_key": "test"}),
            (
                "fortigate",
                "routes",
                {"gateways": {}, "vdom_links": {"Authorization": "test"}},
            ),
            ("stormshield", "config", {"services": {"password": "443"}}),
            ("stormshield", "routes", {"gateways": {}, "token": "test"}),
            ("bigip", "config", {"virtuals": ["/Common/web"], "gateways": {}}),
            ("bigip", "routes", {"gateways": {}, "virtuals": []}),
            (
                "bigip",
                "routes",
                {
                    "gateways": {},
                    "chassis": "c",
                    "domains": {"0": "OTHER"},
                    "route_domain": 0,
                },
            ),
            ("fortigate", "invalid", {}),
        ):
            with (
                self.subTest(kind=kind, scope=scope, options=options),
                self.assertRaises(ValueError),
            ):
                read(client, kind, scope, options)
        client.request.assert_not_called()
