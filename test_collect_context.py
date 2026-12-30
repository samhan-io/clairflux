# SPDX-License-Identifier: GPL-3.0-only
"""Vérifier la séparation des relevés lors de la revue sur base éphémère."""

import json
import secrets
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

import app
import collect
import identity
import inventory
from test_api_bigip import Fixture


class ContextReview(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "test.sqlite"
        self.rules = app.engine.normalize(
            json.loads((app.ROOT / "demo.json").read_text(encoding="utf-8"))
        )
        self.topo = app.routing.normalize(
            json.loads(
                (app.ROOT / "examples/topology.json").read_text(encoding="utf-8")
            ),
            self.rules,
        )
        with closing(app.connect(self.path)) as db, db:
            app.init(db, False)
            identity.provision(
                db, "svc-test", "editor", password=secrets.token_urlsafe(24)
            )
            db.execute(
                "UPDATE versions SET rules=?, topology=? WHERE id=1",
                (app.encode(self.rules), app.encode(self.topo)),
            )
        self.args = (self.path, "svc-test", "API")

    def test_parallel_contexts_are_independent(self):
        # La même destination emprunte soit le pair PAN, soit un autre équipement.
        self.topo["routes"].append(
            {"device": "PA-Users", "prefix": "198.18.12.0/24", "next_hop": "FW-Ouest"}
        )
        result = app.routing.trace_paths(
            self.topo, self.rules, "PA-Users", "198.18.11.5", "198.18.12.10", "tcp", 443
        )
        self.assertTrue(result["complete"])
        paths = {p["hops"][-1]["device"]: p for p in result["paths"]}
        self.assertEqual(paths["PA-Apps"]["status"], "delivered")
        self.assertEqual(paths["PA-Apps"]["hops"][0]["context_link"]["type"], "vsys")
        self.assertEqual(paths["FW-Ouest"]["status"], "denied")
        self.assertNotIn("context_link", paths["FW-Ouest"]["hops"][0])

        # IP et port identiques, domaines différents. Un membre rejoint le
        # parent, l'autre est bloqué avant de pénétrer dans le RD 20.
        services = [v for v in self.topo["virtuals"] if v["device"] == "F5-RD10"]
        services[0]["members"].extend(services[1]["members"])
        result = app.routing.trace_paths(
            self.topo, self.rules, "F5-RD10", "198.18.21.5", "198.18.23.10", "tcp", 443
        )
        self.assertEqual(
            {
                p["hops"][0]["context_link"]["reason"]: p["status"]
                for p in result["paths"]
            },
            {"parent": "delivered", "member": "denied"},
        )

    def test_collection_pan(self):
        device = "PA-Users"
        options = {"vsys": "vsys1", "from_zone": "users", "to_zone": "ext-apps"}
        rows = [r for r in self.rules if r["device"] == device]
        for mismatch in (
            {"vsys": "vsys2"},
            {"to_zone": "other"},
            {"from_zone": "other"},
        ):
            with self.assertRaises(ValueError):
                collect.submit_rows(
                    *self.args, device, rows, pan_options={**options, **mismatch}
                )
        self.assertEqual(
            collect.submit_rows(*self.args, device, rows, pan_options=options)[
                "status"
            ],
            "unchanged",
        )
        result = collect.submit_rows(
            *self.args, device, [dict(rows[0], action="deny")], pan_options=options
        )
        self.assertEqual(result["status"], "created")
        with closing(app.connect(self.path)) as db:
            self.assertEqual(app.fetch(db)[1], 1)
            row = db.execute(
                "SELECT rules,topology FROM versions WHERE id=?", (result["id"],)
            ).fetchone()
            self.assertEqual(
                json.loads(row[1])["profiles"][device]["to_zone"], "ext-apps"
            )
            self.assertEqual(
                next(r for r in json.loads(row[0]) if r["device"] == device)["action"],
                "deny",
            )

    def test_projection_routes(self):
        device = "PA-Users"
        routes = [r for r in self.topo["routes"] if r["device"] == device]
        with self.assertRaises(ValueError):
            collect.submit_change(
                *self.args,
                device,
                routes,
                route_driver="panroutes",
                virtual_router="vr-apps",
            )
        changed = [
            dict(r, context_link="new") if r.get("context_link") else r for r in routes
        ]
        self.assertNotEqual(
            inventory.replace_routes(self.topo, self.rules, device, changed, False),
            self.topo,
        )
        with self.assertRaises(ValueError):
            inventory.replace_routes(
                self.topo,
                self.rules,
                device,
                [
                    dict(r, source_zone="other") if r.get("context_link") else r
                    for r in routes
                ],
                False,
            )

    def test_bigip_ipv6_projection_to_member(self):
        fixture = Fixture()
        fixture.options.update(chassis="LTM-LAB", route_domain=12)
        response = fixture.fetch()
        # Une adresse IPv6 non qualifiée dans la partition Backend relève du RD 17.
        topology = {
            "devices": ["F5-CUSTOMER", "F5-BACKEND", "F5-COMMON", "RTR-CUSTOMER"],
            "profiles": {
                "F5-CUSTOMER": dict(response["profile"], filter="none"),
                "F5-BACKEND": {
                    "kind": "bigip",
                    "filter": "none",
                    "technology": "f5-bigip-ltm",
                    "chassis": "LTM-LAB",
                    "route_domain": 17,
                    "strict_isolation": False,
                },
                "F5-COMMON": {
                    "kind": "bigip",
                    "filter": "none",
                    "technology": "f5-bigip-ltm",
                    "chassis": "LTM-LAB",
                    "route_domain": 0,
                },
            },
            "routes": response["routes"]
            + [
                {"device": "F5-BACKEND", "prefix": "2001:db8:17::/64", "next_hop": None}
            ],
            "virtuals": response["virtuals"],
        }

        def walk():
            return app.routing.trace(
                topology, [], "F5-CUSTOMER", "2001:db8:1::1", "2001:db8::10", "tcp", 443
            )

        path = walk()
        self.assertEqual(path["status"], "delivered")
        self.assertEqual(path["hops"][0]["context_link"]["reason"], "member")
        self.assertEqual(path["hops"][1]["input"]["dst"], "2001:db8:17::9")
        topology["profiles"]["F5-BACKEND"]["strict_isolation"] = True
        self.assertEqual(walk()["status"], "denied")

    def test_collection_domain(self):
        device = "F5-RD10"
        profile = dict(self.topo["profiles"][device])
        profile.pop("parent")
        profile.pop("filter")

        def submit(p):
            return collect.submit_change(
                *self.args,
                device,
                {"profile": p, "virtuals": [], "routes": None},
                ltm=True,
            )

        for mismatch in (
            {},
            dict(profile, route_domain=0),
            dict(profile, chassis="Other"),
        ):
            with self.assertRaises(ValueError):
                submit(mismatch)
        with self.assertRaises(ValueError):
            collect.submit_change(
                *self.args,
                device,
                {"profile": profile, "virtuals": [], "routes": None},
                ltm=True,
                domains={"0": "F5-RD20", "10": device},
            )
        proposal = submit(profile)
        with closing(app.connect(self.path)) as db:
            row = db.execute(
                "SELECT topology FROM versions WHERE id=?", (proposal["id"],)
            ).fetchone()
            updated = json.loads(row[0])["profiles"][device]
            self.assertNotIn("parent", updated)
            self.assertEqual(updated["filter"], "none")
            self.assertEqual(app.fetch(db)[1], 1)
