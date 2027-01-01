# SPDX-License-Identifier: GPL-3.0-only
"""Séparer les constatations par membre, par pair et par flux."""

import unittest

import stateful
from test_stateful import CLUSTER, NOW, event


class HAContext(unittest.TestCase):
    def setUp(self):
        flow = {
            "src": "192.0.2.1",
            "dst": "198.51.100.8",
            "proto": "tcp",
            "src_port": 49999,
            "port": 443,
        }
        self.reply = {
            "src": flow["dst"],
            "dst": flow["src"],
            "proto": "tcp",
            "src_port": 443,
            "port": 49999,
        }
        self.forward = {
            "status": "delivered",
            "hops": [{"device": "A", "input": flow, "output": flow}],
        }
        self.analysis = {
            "path": {
                "status": "delivered",
                "hops": [{"device": "B", "input": self.reply, "profile": {}}],
            }
        }

    def check(self, *rows):
        group = dict(CLUSTER, members=["A", "B", "C"])
        raw = {"clusters": [group], "observations": list(rows)}
        normalized = stateful.normalize(raw, group["members"])
        self.assertEqual(normalized, stateful.normalize(normalized, group["members"]))
        return stateful.diagnose(normalized, self.forward, self.analysis, now=NOW)[
            "checks"
        ][0]

    def test_independent_states(self):
        for health in stateful.HEALTH:
            for config in stateful.CONFIG:
                with self.subTest(health=health, config=config):
                    context = [
                        event(health, ref="health"),
                        event(config, peer="A", ref="config"),
                    ]
                    row = self.check(*context)
                    self.assertEqual(row["status"], "unknown")
                    self.assertNotIn("kind", row)
                    self.assertNotIn("sync", row)
                    self.assertEqual(row["cluster_health"]["kind"], health)
                    self.assertEqual(row["config_sync"]["kind"], config)
                    self.assertEqual(row["config_sync"]["peer"], "A")
                    seen = self.check(*context, event("session", flow=self.reply))
                    self.assertEqual(seen["status"], "observed")
                    self.assertEqual(seen["ref"], "log-42")
                    self.assertEqual(seen["config_sync"]["ref"], "config")
                    self.assertEqual(seen["cluster_health"]["ref"], "health")
                    self.assertEqual(
                        self.check(*context, event("sync_down", peer="A"))["status"],
                        "risk",
                    )

    def test_scope_and_freshness(self):
        row = self.check(
            event("cluster_healthy", "A"),
            event("config_diverged", peer="C"),
            event("cluster_degraded", age=-1),
            event("config_synced", peer="A", age=301),
        )
        self.assertNotIn("cluster_health", row)
        self.assertNotIn("config_sync", row)
        for ages in ((0, 300), (300, 0)):
            row = self.check(*(event("cluster_healthy", age=n) for n in ages))
            self.assertEqual(row["cluster_health"]["observed_at"], NOW.isoformat())

    def test_conflict_does_not_override_explicit_deny(self):
        row = self.check(
            event("cluster_down"),
            event("cluster_healthy"),
            event("config_synced", peer="A"),
            event("config_diverged", peer="A"),
            event("deny", flow=self.reply),
        )
        self.assertEqual(row["status"], "blocked")
        self.assertEqual(row["cluster_health"], {"kind": "conflict"})
        self.assertEqual(row["config_sync"], {"kind": "conflict"})

    def test_reject_inconsistent_scope(self):
        for row in (
            event("cluster_down", "C"),
            event("cluster_down", peer="A"),
            event("cluster_healthy", flow=self.reply),
            event("config_synced"),
            event("config_diverged", peer="C"),
            event("config_diverged", peer="A", flow=self.reply),
        ):
            with self.subTest(row=row), self.assertRaises(ValueError):
                stateful.normalize(
                    {"clusters": [CLUSTER], "observations": [row]}, ["A", "B", "C"]
                )
