# SPDX-License-Identifier: GPL-3.0-only
"""Tests de la projection des équipements et de la revue de routes."""

import json
import secrets
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock

import app
import collect
import identity
import inventory
import routing
import test_api_panos as pan
from connectors import bigip, panos


class Inventory(unittest.TestCase):
    def test_profiles(self):
        names = list(routing.TARGETS)
        self.assertEqual(
            len(names),
            len(
                json.loads(
                    (app.ROOT / "static/targets.json").read_text(encoding="utf-8")
                )
            ),
        )
        for key, row in routing.TARGETS.items():
            with self.subTest(key=key):
                profile = {
                    "technology": key,
                    "kind": row["kind"],
                    "filter": "unknown",
                    "model": "TEST",
                    "version": "lab",
                }
                _, topo = inventory.merge(
                    [], routing.normalize({}, []), "lab", {"profile": profile}
                )
                self.assertEqual(topo["profiles"]["lab"], profile)
                self.assertEqual(
                    routing.trace(topo, [], "lab", "192.0.2.1", "10.0.0.1", "tcp", 443)[
                        "status"
                    ],
                    "unknown_filter",
                )

    def test_atomic_snapshot(self):
        with TemporaryDirectory() as temp:
            path = Path(temp) / "server.sqlite"
            with closing(app.connect(path)) as db:
                app.init(db, False)
                identity.provision(
                    db, "svc-test", "editor", password=secrets.token_urlsafe(24)
                )
                db.commit()

                def accept(result, base):
                    with db:
                        app.api(
                            db,
                            "decide",
                            {"base": base, "id": result["id"], "status": "accepted"},
                            "other",
                            "reviewer",
                        )

                data = (app.ROOT / "examples/snapshot.json").read_text(
                    encoding="utf-8-sig"
                )
                change = collect.submit(path, "svc-test", "snapshot", "lab", data)
                self.assertEqual(app.fetch(db), ([], 1))
                accept(change, 1)
                self.assertEqual(
                    collect.submit(path, "svc-test", "snapshot", "lab", data)["status"],
                    "unchanged",
                )
                row = {
                    "device": "lab",
                    "prefix": "10.12.0.0/16",
                    "next_hop": None,
                    "protocol": "connected",
                    "observed_at": "2026-12-29T12:00:00Z",
                }

                def put():
                    return collect.submit_change(
                        path,
                        "svc-test",
                        "API panroutes",
                        "lab",
                        [row],
                        route_driver="panroutes",
                    )

                proposal = put()
                row["observed_at"] = "2026-12-29T12:10:00Z"
                self.assertEqual(put()["status"], "pending")
                accept(proposal, change["id"])
                self.assertEqual(put()["status"], "unchanged")
                rules, current = app.fetch(db)
                topo = app.topology_for(db, current, rules)
                self.assertEqual(len(topo["routes"]), 2)
                self.assertEqual(len(rules), 1)
                for bad in [
                    {"rules": []},
                    {"nat": [{"device": "elsewhere"}]},
                    {
                        "profile": {
                            "kind": "router",
                            "technology": "no",
                            "filter": "none",
                        }
                    },
                ]:
                    with self.assertRaises(ValueError):
                        inventory.merge(rules, topo, "lab", bad)

    def test_panorama(self):
        client = Mock(secret="test", device="vsys")
        client.request.return_value = pan._Firewall().responses[pan.EXPECTED_XPATH]
        self.assertTrue(panos.fetch(client, {**pan.ZONES, "target": "123456789"}))
        self.assertTrue(client.request.call_args.args[1].endswith("&target=123456789"))
        with self.assertRaises(ValueError):
            panos.fetch(client, {"target": "123&cmd=other"})

    def test_snat(self):
        client = Mock(device="adc", secret="test")
        name = "/Common/web"
        vs = {
            "fullPath": name,
            "enabled": True,
            "destination": "/Common/2001:db8::1.443",
            "mask": "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "ipProtocol": "tcp",
            "translateAddress": "enabled",
            "translatePort": "enabled",
            "pool": "/Common/p",
            "sourceAddressTranslation": {"type": "snat", "pool": "/Common/s"},
        }
        pool = {"fullPath": "/Common/s", "members": ["/Common/2001:db8::22"]}
        members = {
            "items": [
                {
                    "name": "web.8443",
                    "address": "2001:db8:2::1",
                    "session": "monitor-enabled",
                    "state": "up",
                }
            ]
        }

        def trace():
            client.request.side_effect = [
                json.dumps(x)
                for x in (vs, pool, members)
                if x is not pool or vs["sourceAddressTranslation"]["type"] == "snat"
            ]
            virtuals = bigip.fetch(client, {"virtuals": [name]})["virtuals"]
            topo = {
                "devices": ["adc"],
                "profiles": {"adc": {"kind": "bigip", "filter": "none"}},
                "virtuals": virtuals,
                "routes": [
                    {"device": "adc", "prefix": "2001:db8:2::/64", "next_hop": None}
                ],
            }
            return routing.trace(
                topo, [], "adc", "2001:db8::3", "2001:db8::1", "tcp", 443
            )

        self.assertEqual(trace()["flow"]["src"], "2001:db8::22")
        pool["members"].append("/Common/2001:db8::23")
        self.assertEqual(trace()["status"], "unknown_binding")
        vs["sourceAddressTranslation"] = {"type": "automap"}
        self.assertEqual(trace()["status"], "unknown_binding")
        vs["rules"] = ["/Common/redirect"]
        with self.assertRaises(ValueError):
            trace()
