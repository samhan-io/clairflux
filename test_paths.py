# SPDX-License-Identifier: GPL-3.0-only
"""Vérifications fonctionnelles des chemins et des cas indéterminés."""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import adapters
import app
import engine
import routing


class Paths(unittest.TestCase):
    def setUp(self):
        self.rules = json.loads((app.ROOT / "demo.json").read_text(encoding="utf-8"))
        self.topology = json.loads(
            (app.ROOT / "examples/topology.json").read_text(encoding="utf-8")
        )

    def trace(self, src, dst, sport=None):
        return routing.trace(
            self.topology, self.rules, None, src, dst, "tcp", 443, sport
        )

    def test_ipv6_and_nat66(self):
        src, dst = "2001:db8:10::5", "2001:db8:20::10"
        result = self.trace(src, dst)
        self.assertEqual(result["status"], "delivered")
        self.assertEqual(result["hops"][0]["route"]["protocol"], "bgp")
        self.assertEqual(len(result["hops"]), 2)
        self.topology["nat"].append(
            {
                "device": "FW-PAR-01",
                "type": "snat",
                "id": "NAT66",
                "translated_ip": "2001:db8:10::2",
                "translated_port": 50300,
            }
        )
        self.assertEqual(self.trace(src, dst, 40200)["flow"]["src_port"], 50300)
        with self.assertRaises(ValueError):
            self.trace(src, "10.0.0.1")

    def test_ipv6_csv_and_shadow(self):
        text = "device,id,src,dst,proto,port,action,enabled,log,owner\nR,A,any,any,any,any,deny,true,true,Lab\nR,B,any6,any6,any,any,allow,true,true,Lab\nR,C,2001:db8::1,any,tcp,443,deny,true,true,Lab"
        rules = engine.normalize(adapters.parse("csv", text, ""))
        self.assertEqual(rules[2]["dst"], "any6")
        self.assertEqual(
            [x["code"] for x in engine.findings(rules)], ["broad-access", "shadowed"]
        )
        self.assertEqual(
            engine.simulate(rules, "R", "::1", "2001:db8::1", "tcp", 443)["id"], "B"
        )

    def test_cgnat(self):
        call = ("100.64.1.5", "192.0.2.10")
        for port in (None, 49872):
            self.assertEqual(self.trace(*call, port)["status"], "unknown_binding")
        flow = self.trace(*call, 41234)["flow"]
        self.assertEqual((flow["src"], flow["src_port"]), ("203.0.113.8", 53412))
        self.topology["nat"].append(
            {**self.topology["nat"][-1], "id": "C", "translated_port": 55555}
        )
        self.assertEqual(self.trace(*call, 41234)["status"], "ambiguous_nat")

    def test_bigip_and_transit(self):
        call = ("10.90.0.5", "192.0.2.200")
        result = self.trace(*call)
        self.assertEqual(
            [h["profile"]["kind"] for h in result["hops"]],
            ["switch_l3", "router", "bigip"],
        )
        self.assertEqual(result["flow"]["dst"], "10.91.0.8")
        self.assertEqual(result["flow"]["port"], 8443)
        members = self.topology["virtuals"][0]["members"]
        members[1]["state"] = "up"
        self.assertEqual(self.trace(*call)["status"], "unknown_member")
        for m in members:
            m["state"] = "down"
        self.assertEqual(self.trace(*call)["status"], "no_member")
        self.assertEqual(self.trace(call[0], "192.0.2.201")["status"], "unknown_filter")

    def test_auto_departure(self):
        self.assertEqual(self.trace("192.0.2.250", "10.20.0.10")["status"], "denied")
        self.assertEqual(
            self.trace("203.0.113.55", "10.20.0.10")["status"], "unknown_source"
        )
        self.topology["routes"].append(
            {"device": "FW-LYS-01", "prefix": "10.90.0.0/24", "next_hop": None}
        )
        self.assertEqual(
            self.trace("10.90.0.1", "192.0.2.200")["status"], "ambiguous_source"
        )

    def test_cache_and_candidate(self):
        with TemporaryDirectory() as temp:
            path = Path(temp) / "demo.sqlite"
            origin = "http://127.0.0.1:8765"
            client = app.create_app(path, origin, True).test_client()

            def call(route, **values):
                return client.post(
                    "/api/" + route,
                    base_url=origin,
                    headers={"Origin": origin},
                    json=values,
                )

            initial = call("state").json
            flow = {
                "src": "10.90.0.5",
                "dst": "192.0.2.200",
                "proto": "tcp",
                "port": 443,
            }
            self.assertEqual(call("trace", base=1, **flow).json["status"], "delivered")
            initial["topology"]["virtuals"][0]["members"][0]["state"] = "down"
            number = call(
                "propose",
                base=1,
                kind="topology",
                text=json.dumps(initial["topology"]),
                note="Indisponibilité",
            ).json["id"]
            self.assertEqual(
                call("trace", base=1, candidate=number, **flow).json["status"],
                "no_member",
            )
            call("decide", base=1, id=number, status="accepted")
            self.assertEqual(call("trace", base=1, **flow).status_code, 400)
            self.assertEqual(
                call("trace", base=number, **flow).json["status"], "no_member"
            )
            self.assertEqual(call("state").json["report"]["version"], number)
