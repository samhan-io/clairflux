# SPDX-License-Identifier: GPL-3.0-only
"""Intégration des versions SQLite et du moteur, sans serveur ni données réelles."""

import sqlite3
import unittest
from unittest.mock import patch

from app import ROOT, api, encode, init


class Versions(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        init(self.db)

    def call(self, route, **kwargs):
        with self.db:
            return api(self.db, route, kwargs)

    def propose(self, base=1, **kwargs):
        return self.call("propose", base=base, note="Revue", **kwargs)["id"]

    def sample(self):
        return self.propose(
            kind="csv",
            device="",
            text=(ROOT / "examples/rules.csv").read_text(encoding="utf-8-sig"),
        )

    def test_paths_by_version(self):
        flow = {
            "base": 1,
            "device": "",
            "src": "2001:db8:31::5",
            "dst": "2001:db8:32::10",
            "proto": "tcp",
            "port": 443,
        }
        self.assertEqual(self.call("trace", **flow)["status"], "ambiguous_route")
        result = self.call("trace", multipath=True, **flow)
        self.assertTrue(result["complete"])
        self.assertFalse(result["truncated"])
        self.assertCountEqual(
            [p["status"] for p in result["paths"]], ["delivered", "denied"]
        )
        with self.assertRaises(ValueError):
            self.call("trace", multipath="false", **flow)
        rules = self.call("state")["rules"]
        next(row for row in rules if row["device"] == "FW-Ouest")["action"] = "allow"
        candidate = self.propose(kind="json", editing=True, text=encode(rules))
        future = self.call("trace", multipath=True, candidate=candidate, **flow)
        self.assertEqual([p["status"] for p in future["paths"]], ["delivered"] * 2)

    def test_return_analysis(self):
        flow = {
            "base": 1,
            "device": "",
            "src": "198.18.51.5",
            "dst": "198.18.52.10",
            "proto": "tcp",
            "src_port": 51000,
            "port": 443,
        }
        self.assertNotIn("return_analysis", self.call("trace", **flow))
        answer = self.call("trace", **flow, roundtrip=True)["return_analysis"]
        self.assertEqual(answer["expected"], ["RTR-DMZ", "FW-Centre", "RTR-LAN"])
        self.assertEqual(answer["observed"], ["RTR-DMZ", "RTR-Sud", "RTR-LAN"])
        self.assertEqual(answer["divergence"], 1)
        self.assertEqual(answer["verdict"], "asymmetric")
        for options in (
            {"roundtrip": "false"},
            {"return_device": "FW-Centre"},
            {"roundtrip": True, "return_device": "unknown-device"},
        ):
            with self.assertRaises(ValueError):
                self.call("trace", **flow, **options)
        other = self.call("trace", **flow, roundtrip=True, return_device="FW-Centre")[
            "return_analysis"
        ]
        self.assertEqual(other["divergence"], 0)
        topology = self.call("state")["topology"]
        topology["routes"] = [
            r for r in topology["routes"] if r["prefix"] != "198.18.51.0/25"
        ]
        candidate = self.propose(kind="topology", text=encode(topology))
        future = self.call("trace", **flow, roundtrip=True, candidate=candidate)
        self.assertEqual(future["return_analysis"]["verdict"], "symmetric")
        self.assertEqual(
            self.call("trace", **flow, roundtrip=True)["return_analysis"], answer
        )

    def test_roundtrip_per_branch(self):
        result = self.call(
            "trace",
            base=1,
            device="",
            src="2001:db8:31::5",
            dst="2001:db8:32::10",
            proto="tcp",
            port=443,
            roundtrip=True,
            multipath=True,
        )
        self.assertEqual(
            {p["status"]: p["return_analysis"]["verdict"] for p in result["paths"]},
            {"delivered": "symmetric", "denied": "unknown"},
        )

    def test_multiple_returns_by_version(self):
        flow = {
            "base": 1,
            "device": "",
            "src": "198.18.53.5",
            "dst": "198.18.54.10",
            "proto": "tcp",
            "port": 443,
            "src_port": 51000,
            "roundtrip": True,
            "multipath": True,
        }
        result = self.call("trace", **flow)
        self.assertEqual(len(result["paths"]), 2)
        for forward in result["paths"]:
            self.assertEqual(
                forward["return_analysis"]["path"]["status"], "ambiguous_route"
            )
            returns = forward["return_paths"]
            self.assertTrue(returns["complete"])
            self.assertFalse(returns["truncated"])
            self.assertEqual(len(returns["paths"]), 2)
            for item in returns["paths"]:
                same = item["observed"][1] == forward["hops"][1]["device"]
                self.assertEqual(item["verdict"], "symmetric" if same else "asymmetric")
                self.assertEqual(item["divergence"], None if same else 1)
        # Supprimer une seule possibilité de retour dans une version en attente.
        topo = self.call("state")["topology"]
        topo["routes"] = [
            r
            for r in topo["routes"]
            if not (
                r["device"] == "RTR-DMZ"
                and r["prefix"] == "198.18.53.0/24"
                and r["next_hop"] == "RTR-Sud"
            )
        ]
        candidate = self.propose(kind="topology", text=encode(topo))
        future = self.call("trace", **flow, candidate=candidate)
        self.assertEqual(
            [len(p["return_paths"]["paths"]) for p in future["paths"]], [1, 1]
        )
        self.assertEqual(self.call("trace", **flow), result)
        with patch("return_path.MAX_TOTAL_PATHS", 1):
            partial = self.call("trace", **flow)
            self.assertTrue(partial["complete"])
            self.assertEqual(
                [len(p["return_paths"]["paths"]) for p in partial["paths"]], [1, 0]
            )
            self.assertTrue(
                all(p["return_paths"]["truncated"] for p in partial["paths"])
            )
        for p in self.call("trace", **{**flow, "roundtrip": False})["paths"]:
            self.assertNotIn("return_paths", p)
            self.assertNotIn("return_analysis", p)

    def test_decision_is_atomic(self):
        first, second = self.sample(), self.sample()
        self.assertEqual(self.call("state")["current"], 1)
        self.call("decide", base=1, id=second, status="accepted")
        self.assertEqual(self.call("state")["history"][1]["status"], "stale")
        for base in (1, second):
            with self.assertRaises(ValueError):
                self.call("decide", base=base, id=first, status="accepted")

    def test_demo_restore(self):
        initial = self.call("state")
        change = self.sample()
        self.call("decide", id=change, status="accepted", base=1)
        self.assertFalse(self.call("state")["demo"])
        self.assertEqual(len(self.call("state")["rules"]), 2)
        restore = self.propose(change, kind="restore", id=1)
        self.call("decide", id=restore, status="accepted", base=change)
        self.assertEqual(self.call("state")["rules"], initial["rules"])
        self.assertTrue(self.call("state")["demo"])

    def test_rejection_and_simulation(self):
        rules = self.call("state")["rules"]
        flow = {
            "base": 1,
            "device": rules[0]["device"],
            "src": "10.10.1.5",
            "dst": "10.20.0.10",
            "proto": "tcp",
            "port": 443,
        }
        rules[0]["action"] = "deny"
        change = self.propose(kind="json", editing=True, text=encode(rules))
        self.assertEqual(len(self.call("review", id=change)["diff"]), 1)
        self.assertEqual(self.call("simulate", **flow)["action"], "allow")
        self.assertEqual(
            self.call("simulate", candidate=change, **flow)["action"], "deny"
        )
        self.call("decide", base=1, id=change, status="rejected")
        self.assertEqual(self.call("state")["current"], 1)

    def test_invalid_json_never_saved(self):
        rule = self.call("state")["rules"][0]
        for text in [
            '[{"id":"a","id":"b"}]',
            encode([dict(rule, zone="outside")]),
            encode([dict(rule, src="10.0.0.1/8")]),
        ]:
            with self.assertRaises(ValueError):
                self.propose(kind="json", text=text)
        self.assertEqual(len(self.call("state")["history"]), 1)
