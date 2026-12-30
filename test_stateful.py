# SPDX-License-Identifier: GPL-3.0-only
"""Comparer les relevés locaux aux tuples réels de chaque saut simulé."""

import unittest
from copy import deepcopy
from datetime import UTC, datetime, timedelta

import return_path
import routing
import stateful
from test_routing import nat, route, rule

NOW = datetime(2026, 1, 1, 12, tzinfo=UTC)
CLUSTER = {
    "id": "HQ",
    "vendor": "Exemple",
    "mode": "active-passive",
    "members": ["A", "B"],
}


def event(kind, device="B", *, age=0, **fields):
    return {
        "kind": kind,
        "device": device,
        "observed_at": (NOW - timedelta(seconds=age)).isoformat(),
        "ref": "log-42",
        **fields,
    }


class Stateful(unittest.TestCase):
    def setUp(self):
        self.devices = ["A", "B", "C"]
        self.flow = {
            "src": "192.0.2.1",
            "dst": "198.51.100.8",
            "src_port": 49999,
            "port": 443,
            "proto": "tcp",
        }
        self.topology = {
            "devices": self.devices,
            "routes": [
                route("A", "198.51.100.0/24"),
                route("A", "192.0.2.0/24"),
                route("B", "192.0.2.0/24"),
            ],
        }
        self.prepare()

    def prepare(self, start="B", ipv6=False):
        rules = [rule("A", src="any6", dst="any6")] if ipv6 else [rule("A")]
        compiled = routing.compile_policy(self.topology, rules)
        self.forward = routing.trace_compiled(compiled, "A", **self.flow)
        self.analysis = return_path.analyze(compiled, self.forward, start=start)
        self.reply = self.analysis["path"]["hops"][0]["input"]

    def diagnose(self, *events):
        normalized = stateful.normalize(
            {"clusters": [CLUSTER], "observations": list(events)}, self.devices
        )
        self.assertEqual(normalized, stateful.normalize(normalized, self.devices))
        return stateful.diagnose(normalized, self.forward, self.analysis, now=NOW)

    def test_asymmetry_and_sync_are_not_proof(self):
        self.assertEqual(self.analysis["verdict"], "asymmetric")
        self.assertEqual(self.diagnose()["status"], "unknown")
        peer = event("session", "A", flow=self.flow)
        self.assertEqual(
            self.diagnose(peer, event("sync_up", peer="A"))["status"], "unknown"
        )
        for kind in ("sync_disabled", "sync_down"):
            self.assertEqual(
                self.diagnose(peer, event(kind, peer="A"))["status"], "risk"
            )
        local = event("replicated", flow=self.flow, peer="A")
        result = self.diagnose(peer, local)
        self.assertEqual(result["status"], "observed")
        self.assertEqual(result["checks"][0]["ref"], "log-42")
        self.assertEqual(result["checks"][0]["device"], "B")

    def test_direction_and_tuple(self):
        deny = event("deny", flow=self.reply)
        self.assertEqual(self.diagnose(deny)["status"], "blocked")
        self.assertEqual(
            self.diagnose(event("deny", flow=self.flow))["status"], "unknown"
        )
        for key, value in (
            ("proto", "udp"),
            ("src_port", 444),
            ("port", 50000),
            ("src", "192.0.2.9"),
            ("dst", "198.51.100.9"),
        ):
            with self.subTest(field=key):
                altered = {**self.reply, key: value}
                self.assertEqual(
                    self.diagnose(event("deny", flow=altered))["status"], "unknown"
                )
        self.assertEqual(
            self.diagnose(event("session_missing", flow=self.reply))["status"], "risk"
        )

    def test_freshness_and_conflict(self):
        for age in (-1, 301):
            self.assertEqual(
                self.diagnose(event("deny", flow=self.reply, age=age))["status"],
                "unknown",
            )
        present = event("session", flow=self.flow, age=300)
        self.assertEqual(self.diagnose(present)["status"], "observed")
        for kind in ("deny", "session_missing"):
            self.assertEqual(
                self.diagnose(event(kind, flow=self.reply), present)["status"],
                "unknown",
            )
        self.assertEqual(
            self.diagnose(event("sync_down", peer="A"), event("sync_up", peer="A"))[
                "status"
            ],
            "unknown",
        )

    def test_translation_same_device_and_peer(self):
        self.topology["nat"] = [
            nat(
                "A",
                "exit",
                "203.0.113.1",
                "snat",
                src=self.flow["src"],
                translated_port=50010,
            )
        ]
        self.prepare(start="A")
        self.assertEqual(self.reply["port"], 50010)
        self.assertEqual(
            self.diagnose(event("session", "A", flow=self.flow))["status"], "observed"
        )
        self.assertEqual(
            self.diagnose(event("session", "A", flow=self.reply))["status"], "observed"
        )
        self.prepare()
        result = self.diagnose(event("replicated", flow=self.flow, peer="A"))
        self.assertEqual(result["checks"][0]["status"], "observed")
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(
            self.diagnose(event("deny", flow=self.reply))["status"], "blocked"
        )

    def test_all_return_members(self):
        self.topology["routes"][2]["next_hop"] = "C"
        self.topology["routes"].append(route("C", "192.0.2.0/24"))
        self.prepare()
        e = event("session", flow=self.flow)
        self.assertEqual(self.diagnose(e)["status"], "unknown")
        self.assertEqual(
            self.diagnose(e, event("session", "C", flow=self.flow))["status"],
            "observed",
        )
        self.assertEqual(
            self.diagnose(e, event("deny", "C", flow=self.reply))["status"], "blocked"
        )

    def test_ipv6_and_missing_port(self):
        self.topology["routes"] = [route(d, "::/0") for d in ("A", "B")]
        self.flow.update(src="2001:db8::1", dst="2001:db8::2", proto="udp")
        self.prepare(ipv6=True)
        session = event("session", flow=dict(self.flow, src="2001:0db8::1"))
        self.assertEqual(self.diagnose(session)["status"], "observed")
        self.flow["src_port"] = None
        self.prepare(ipv6=True)
        self.assertEqual(self.diagnose(session)["status"], "unknown")

    def test_invalid_inputs(self):
        for raw in (
            {"clusters": [CLUSTER, dict(CLUSTER, id="other")]},
            {"clusters": [dict(CLUSTER, members=["A", "A"])]},
            {"clusters": [dict(CLUSTER, members=["A", "D"])]},
            {"clusters": [dict(CLUSTER, members=["A"])]},
            {"unknown": []},
        ):
            with self.assertRaises(ValueError):
                stateful.normalize(raw, self.devices)
        for row in (
            event("session"),
            event("replicated", flow=self.flow),
            event("session", flow=self.flow, peer="A"),
            event("session", flow=self.flow, observed_at="2026-01-01T12:00:00"),
            event("session", flow=dict(self.flow, port=True)),
            event("session", flow=dict(self.flow, src_port=None)),
            event("session", flow=dict(self.flow, dst="::1")),
            event("sync_down", peer="B"),
            event("sync_up", peer="C"),
            event("sync_up", peer="A", flow=self.flow),
            event("allow", flow=self.flow),
        ):
            saved = deepcopy(row)
            with self.assertRaises(ValueError):
                self.diagnose(row)
            self.assertEqual(row, saved)
