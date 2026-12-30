# SPDX-License-Identifier: GPL-3.0-only
"""Relevés iControl REST synthétiques avec plusieurs domaines BIG-IP."""

import json
import unittest

import routing
from connectors import bigip


class Fixture:
    def __init__(self):
        self.device = "F5-CUSTOMER"
        self.secret = "fixture"
        self.options = {
            "virtuals": ["/Tenant/web"],
            "chassis": "F5-LAB",
            "route_domain": 12,
            "domains": {"0": "F5-COMMON", "12": self.device, "17": "F5-BACKEND"},
            "gateways": {
                "192.0.2.1": "RTR-CUSTOMER",
                "2001:db8:17::1%17": "F5-BACKEND",
            },
        }
        self.responses = {
            "net/route-domain": {
                "items": [
                    {"fullPath": "/Common/0", "id": 0},
                    {
                        "fullPath": "/Tenant/client",
                        "id": 12,
                        "parent": "/Common/0",
                        "strict": "disabled",
                    },
                    {"fullPath": "/Backend/servers", "id": 17, "strict": "disabled"},
                ]
            },
            "auth/partition": {
                "items": [
                    {"name": "Common"},
                    {"name": "Tenant", "defaultRouteDomain": 12},
                    {"name": "Backend", "defaultRouteDomain": 17},
                ]
            },
            "ltm/virtual/~Tenant~web": {
                "fullPath": "/Tenant/web",
                "enabled": True,
                "destination": "/Tenant/2001:db8::10%12.443",
                "source": "::/0",
                "mask": "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                "ipProtocol": "tcp",
                "translateAddress": "enabled",
                "translatePort": "enabled",
                "pool": "/Backend/web",
            },
            "ltm/pool/~Backend~web/members": {
                "items": [
                    {
                        "name": "server.8443",
                        "address": "2001:db8:17::9",
                        "session": "monitor-enabled",
                        "state": "up",
                    },
                ]
            },
            "net/route": {
                "items": [
                    {
                        "network": "198.51.100.0/24",
                        "gw": "192.0.2.1",
                        "partition": "Tenant",
                    },
                    {
                        "network": "198.51.100.0/24",
                        "gw": "192.0.2.1",
                        "partition": "Common",
                    },
                    {
                        "network": "default-inet6%12",
                        "gw": "2001:db8:17::1%17",
                        "partition": "Tenant",
                    },
                    {
                        "network": "2001:db8:17::%17/64",
                        "blackhole": True,
                        "partition": "Backend",
                    },
                ]
            },
        }

    def request(self, method, path, *, headers):
        assert method == "GET" and headers == {"X-F5-Auth-Token": self.secret}
        assert path.startswith("/mgmt/tm/")
        return json.dumps(self.responses[path.removeprefix("/mgmt/tm/")])

    def fetch(self):
        return bigip.fetch(self, self.options)


class BigipTest(unittest.TestCase):
    def test_domain_partition_scope_and_parent(self):
        result = Fixture().fetch()
        self.assertEqual(
            result["profile"],
            {
                "kind": "bigip",
                "technology": "f5-bigip-ltm",
                "route_domain": 12,
                "chassis": "F5-LAB",
                "strict_isolation": False,
                "parent": "F5-COMMON",
            },
        )
        self.assertEqual(
            result["routes"],
            [
                {
                    "device": "F5-CUSTOMER",
                    "prefix": "198.51.100.0/24",
                    "next_hop": "RTR-CUSTOMER",
                    "protocol": "static",
                },
                {
                    "device": "F5-CUSTOMER",
                    "prefix": "::/0",
                    "next_hop": "F5-BACKEND",
                    "protocol": "static",
                    "context_link": "Passerelle 2001:db8:17::1%17",
                },
            ],
        )
        virtual = result["virtuals"][0]
        self.assertEqual(virtual["vip"], "2001:db8::10")
        self.assertEqual(
            virtual["members"],
            [{"ip": "2001:db8:17::9", "port": 8443, "route_domain": 17, "state": "up"}],
        )

    def test_profile_only_without_local_services(self):
        f = Fixture()
        f.device = "F5-COMMON"
        f.options.update(route_domain=0, virtuals=[])
        f.options.pop("gateways")
        result = f.fetch()
        self.assertEqual(result["profile"]["route_domain"], 0)
        self.assertTrue(result["profile"]["strict_isolation"])
        self.assertNotIn("parent", result["profile"])
        self.assertEqual(result["virtuals"], [])
        self.assertIsNone(result["routes"])

    def test_collected_member_traces_in_its_own_domain(self):
        f = Fixture()
        ingress = f.fetch()
        f.device = "F5-BACKEND"
        f.options.update(route_domain=17, virtuals=[])
        f.options.pop("gateways")
        backend = f.fetch()
        f.device = "F5-COMMON"
        f.options.update(route_domain=0)
        common = f.fetch()
        topology = {
            "devices": ["F5-CUSTOMER", "F5-COMMON", "F5-BACKEND", "RTR-CUSTOMER"],
            "profiles": {
                name: dict(data["profile"], filter="none")
                for name, data in (
                    ("F5-CUSTOMER", ingress),
                    ("F5-COMMON", common),
                    ("F5-BACKEND", backend),
                )
            },
            "virtuals": ingress["virtuals"],
            "routes": ingress["routes"]
            + [
                {"device": name, "prefix": "2001:db8:17::/64", "next_hop": None}
                for name in ("F5-CUSTOMER", "F5-BACKEND")
            ],
        }

        def trace():
            return routing.trace(
                topology, [], "F5-CUSTOMER", "2001:db8::1", "2001:db8::10", "tcp", 443
            )

        result = trace()
        self.assertEqual(result["status"], "delivered")
        self.assertEqual(
            [h["device"] for h in result["hops"]], ["F5-CUSTOMER", "F5-BACKEND"]
        )
        self.assertEqual(result["hops"][0]["context_link"]["reason"], "member")
        self.assertEqual(result["flow"]["dst"], "2001:db8:17::9")
        self.assertEqual(result["flow"]["port"], 8443)
        topology["profiles"]["F5-BACKEND"]["strict_isolation"] = True
        denied = trace()
        self.assertEqual(denied["status"], "denied")
        self.assertTrue(denied["hops"][0]["context_link"]["blocked"])

    def test_vip_and_member_must_retain_scope(self):
        f = Fixture()
        vs = f.responses["ltm/virtual/~Tenant~web"]
        vs["destination"] = "/Tenant/2001:db8::10%17.443"
        with self.assertRaisesRegex(ValueError, "VIP hors du Route Domain"):
            f.fetch()
        vs["destination"] = "/Tenant/2001:db8::10.443"
        f.responses["ltm/pool/~Backend~web/members"]["items"][0]["address"] = (
            "2001:db8:17::9%12"
        )
        member = f.fetch()["virtuals"][0]["members"][0]
        self.assertNotIn("route_domain", member)
        f.options["domains"].pop("17")
        f.responses["ltm/pool/~Backend~web/members"]["items"][0]["address"] = (
            "2001:db8:17::9%17"
        )
        with self.assertRaisesRegex(ValueError, "Domaine du membre absent de domains"):
            f.fetch()

    def test_unknown_parent_gateway_or_partition_refuses_projection(self):
        f = Fixture()
        f.options["domains"].pop("0")
        with self.assertRaisesRegex(ValueError, "domaine parent"):
            f.fetch()
        f.options["domains"]["0"] = "F5-COMMON"
        f.options["gateways"]["2001:db8:17::1%17"] = "F5-COMMON"
        with self.assertRaisesRegex(ValueError, "passerelle inter-domaines"):
            f.fetch()
        f.responses["auth/partition"]["items"].pop(1)
        with self.assertRaisesRegex(ValueError, "Domaine par défaut"):
            f.fetch()

    def test_no_scope_in_legacy_mode(self):
        f = Fixture()
        f.options = {"virtuals": ["/Tenant/web"]}
        with self.assertRaisesRegex(ValueError, "Activer la collecte par Route Domain"):
            f.fetch()

    def test_reject_incomplete_domain_collection(self):
        f = Fixture()
        f.responses["net/route-domain"]["totalItems"] = 4
        with self.assertRaises(ValueError):
            f.fetch()
