# SPDX-License-Identifier: GPL-3.0-only
"""Tests hors réseau du remplacement ciblé des routes Linux."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr
from copy import deepcopy
from pathlib import Path

import fib
import routing

STAMP = "2026-12-29T11:00:00Z"
TOPO = {
    "devices": ["A", "B", "C"],
    "routes": [
        {"device": "A", "prefix": "10.0.0.0/8", "next_hop": "B"},
        {"device": "B", "prefix": "192.0.2.0/24", "next_hop": None},
        {"device": "A", "prefix": "2001:db8::/32", "next_hop": "C"},
    ],
    "nat": [
        {"id": "egress", "device": "A", "type": "snat", "translated_ip": "192.0.2.5"}
    ],
}
NAMES = {"192.0.2.1": "B", "192.0.2.2": "C", "fe80::1%eth0": "B", "fe80::1%eth1": "C"}
ROUTE = {
    "dst": "default",
    "protocol": "static",
    "gateway": "192.0.2.1",
    "dev": "eth0",
    "metric": 10,
    "flags": [],
}
CONNECTED = {
    "dst": "192.0.2.0/24",
    "protocol": "kernel",
    "dev": "eth0",
    "scope": "link",
    "prefsrc": "192.0.2.5",
}
ECMP = {
    "dst": "default",
    "protocol": "bgp",
    "nexthops": [
        {"gateway": f"192.0.2.{i}", "dev": "eth0", "weight": 2, "flags": []}
        for i in (1, 2)
    ],
}


def convert(**kwargs):
    return fib.import_fib(TOPO, "A", NAMES, STAMP, **kwargs)


class FibTests(unittest.TestCase):
    def test_selective_merge(self):
        before = deepcopy(TOPO)
        result = convert(ipv4=[CONNECTED, ROUTE])
        self.assertEqual(TOPO, before)
        self.assertEqual(result["nat"], routing.normalize(TOPO, [])["nat"])
        self.assertEqual(result["routes"][:2], TOPO["routes"][1:])
        self.assertEqual(
            [(r["prefix"], r["next_hop"], r["protocol"]) for r in result["routes"][2:]],
            [("192.0.2.0/24", None, "connected"), ("0.0.0.0/0", "B", "static")],
        )
        self.assertEqual(
            result["routes"][-1]["observed_at"], "2026-12-29T11:00:00+00:00"
        )

    def test_dual_stack(self):
        rows = [
            {
                "dst": "2001:db8::/64",
                "dev": "eth0",
                "protocol": "kernel",
                "metric": 256,
                "pref": "medium",
            },
            {
                "dst": "default",
                "dev": "eth1",
                "gateway": "fe80::1",
                "protocol": "ospf",
                "pref": "medium",
            },
            {
                "dst": "2001:db8:1::1",
                "dev": "eth0",
                "gateway": "fe80::1",
                "protocol": "isis",
            },
        ]
        result = convert(ipv4=[ROUTE], ipv6=rows)
        self.assertEqual(
            [(r["prefix"], r["next_hop"]) for r in result["routes"][-3:]],
            [("2001:db8::/64", None), ("::/0", "C"), ("2001:db8:1::1/128", "B")],
        )

    def test_ecmp(self):
        routes = convert(ipv4=[ECMP])["routes"][-2:]
        self.assertEqual([r["next_hop"] for r in routes], ["B", "C"])
        self.assertTrue(all(r["protocol"] == "bgp" for r in routes))

    def test_invalid_snapshots(self):
        for changes in (
            {"type": "blackhole"},
            {"from": "all"},
            {"table": "other"},
            {"flags": ["linkdown"]},
            {"protocol": "dhcp"},
            {"gateway": "192.0.2.9"},
            {"gateway": "2001:db8::1"},
            {"nhid": 1},
            {"pref": "high"},
            {"metric": True},
            {"dst": "192.0.2.3/24"},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                convert(ipv4=[ROUTE | changes])
        for rows in (
            [],
            [ROUTE, ROUTE | {"metric": 99}],
            [CONNECTED | {"scope": "host"}],
            [ECMP | {"gateway": "192.0.2.1"}],
        ):
            with self.assertRaises(ValueError):
                convert(ipv4=rows)
        for changes in ({"weight": 3}, {"flags": ["dead"]}, {"gateway": "192.0.2.2"}):
            row = deepcopy(ECMP)
            row["nexthops"][0].update(changes)
            with self.assertRaises(ValueError):
                convert(ipv4=[row])

    def test_parameters(self):
        with self.assertRaises(ValueError):
            convert()
        for device, names, stamp in [
            ("A", NAMES, "2026-12-29T11:00:00"),
            ("A", {"fe80::1": "B"}, STAMP),
            ("X", NAMES, STAMP),
            ("A", {"192.0.2.1": "A"}, STAMP),
        ]:
            with self.assertRaises(ValueError):
                fib.import_fib(TOPO, device, names, stamp, ipv4=[ROUTE])

    def test_cli_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stderr(io.StringIO()):
            target = Path(tmp) / "review.json"
            args = ["--device", "A", "--observed-at", STAMP, "--output", str(target)]
            for name, obj in [
                ("topology", TOPO),
                ("gateways", NAMES),
                ("ipv4", [ROUTE]),
            ]:
                path = Path(tmp) / (name + ".json")
                path.write_text(json.dumps(obj), encoding="utf-8")
                args.extend(["--" + name, str(path)])
            fib.main(args)
            self.assertEqual(json.loads(target.read_bytes()), convert(ipv4=[ROUTE]))
            before = target.read_bytes()
            with self.assertRaises(SystemExit):
                fib.main(args)
            self.assertEqual(target.read_bytes(), before)
            path.write_text('[{"dst":"default","dst":"default"}]', encoding="utf-8")
            args[5] = str(Path(tmp) / "invalid.json")
            with self.assertRaises(SystemExit):
                fib.main(args)
            self.assertFalse(Path(args[5]).exists())
