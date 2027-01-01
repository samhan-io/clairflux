# SPDX-License-Identifier: GPL-3.0-only
"""Matrice synthétique HA et corrélation des sessions en retour asymétrique."""

import unittest
from copy import deepcopy

import return_path
import routing
import stateful
from test_routing import route, rule
from test_stateful import NOW, event


class HAMatrix(unittest.TestCase):
    def setUp(self):
        self.flow = {
            "src": "192.0.2.1",
            "dst": "198.51.100.8",
            "src_port": 49999,
            "port": 443,
            "proto": "tcp",
        }
        topology = {
            "devices": ["A", "B", "C"],
            "routes": [
                route("A", "198.51.100.0/24"),
                route("A", "192.0.2.0/24"),
                route("B", "192.0.2.0/24"),
            ],
        }
        compiled = routing.compile_policy(topology, [rule("A")])
        self.forward = routing.trace_compiled(compiled, "A", **self.flow)
        self.analysis = return_path.analyze(compiled, self.forward, start="B")
        self.reply = self.analysis["path"]["hops"][0]["input"]
        self.assertEqual(self.analysis["verdict"], "asymmetric")

    def diagnose(self, observations, vendor="FortiGate", mode="active-passive"):
        source = {
            "clusters": [
                {"id": "ha", "vendor": vendor, "mode": mode, "members": ["A", "B", "C"]}
            ],
            "observations": observations,
        }
        return stateful.diagnose(
            stateful.normalize(source, ["A", "B", "C"]),
            self.forward,
            self.analysis,
            now=NOW,
        )

    def test_vendor_and_ha_mode_do_not_prove_session(self):
        for vendor in ("FortiGate", "PAN-OS", "BIG-IP", "SNS"):
            for mode in ("active-passive", "active-active"):
                with self.subTest(vendor=vendor, mode=mode):
                    sync = event("sync_up", peer="A")
                    self.assertEqual(
                        self.diagnose([sync], vendor, mode)["status"], "unknown"
                    )
                    missing = event("session_missing", flow=self.reply)
                    self.assertEqual(
                        self.diagnose([sync, missing], vendor, mode)["status"], "risk"
                    )
                    deny = event("deny", flow=self.reply)
                    self.assertEqual(
                        self.diagnose([sync, deny], vendor, mode)["status"], "blocked"
                    )

    def test_other_cluster_peer_does_not_prove_replication_or_sync_fault(self):
        for kind in ("sync_up", "sync_down", "sync_disabled"):
            with self.subTest(kind=kind):
                result = self.diagnose([event(kind, peer="C")])
                self.assertEqual(result["status"], "unknown")
                self.assertNotIn("sync", result["checks"][0])
        replicated = event("replicated", peer="C", flow=self.flow)
        self.assertEqual(self.diagnose([replicated])["status"], "unknown")
        replicated["peer"] = "A"
        self.assertEqual(self.diagnose([replicated])["status"], "observed")

    def test_stale_or_future_conflict_cannot_override_fresh_evidence(self):
        session = event("session", flow=self.flow)
        for age in (-1, 301):
            with self.subTest(age=age):
                stale_deny = event("deny", flow=self.reply, age=age)
                for events in ([session, stale_deny], [stale_deny, session]):
                    self.assertEqual(self.diagnose(events)["status"], "observed")
        conflict = event("deny", flow=self.reply, age=300)
        for events in ([session, conflict], [conflict, session]):
            original = deepcopy(events)
            self.assertEqual(self.diagnose(events)["status"], "unknown")
            self.assertEqual(events, original)


if __name__ == "__main__":
    unittest.main()
