# SPDX-License-Identifier: GPL-3.0-only
"""Vérifier le plan libvirt hors ligne, sans image ni hyperviseur."""

import json
import tempfile
import unittest
from pathlib import Path
from xml.etree import ElementTree as ET

from lab.appliances import VENDORS, generate


class AppliancePlanTest(unittest.TestCase):
    def test_isolated_pairs_and_clients(self):
        names, bridges, macs = set(), set(), set()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for vendor in VENDORS:
                out = root / vendor
                plan = generate(
                    out,
                    "recette",
                    vendor,
                    root / "fw.qcow2",
                    root / "guest.qcow2",
                    4,
                    8192,
                )
                self.assertEqual(json.loads((out / "plan.json").read_text()), plan)
                self.assertEqual({p.suffix for p in out.iterdir()}, {".xml", ".json"})
                self.assertEqual(len(plan["networks"]), 5)
                self.assertEqual(len(plan["guests"]), 4)
                for net in plan["networks"].values():
                    xml = ET.parse(out / net["xml"]).getroot()
                    self.assertEqual(xml.findtext("name"), net["name"])
                    self.assertEqual(xml.find("bridge").get("name"), net["bridge"])
                    self.assertIsNone(xml.find("forward"))
                    self.assertIsNone(xml.find("ip"))
                    self.assertNotIn(net["bridge"], bridges)
                    self.assertLessEqual(len(net["bridge"]), 15)
                    bridges.add(net["bridge"])
                disks = set()
                for role, guest in plan["guests"].items():
                    xml = ET.parse(out / guest["xml"]).getroot()
                    self.assertEqual(xml.get("type"), "kvm")
                    self.assertEqual(xml.findtext("name"), guest["name"])
                    self.assertNotIn(guest["name"], names)
                    names.add(guest["name"])
                    self.assertEqual(
                        xml.find("devices/graphics").get("listen"), "127.0.0.1"
                    )
                    self.assertEqual(
                        xml.find("devices/disk/source").get("file"), guest["disk"]
                    )
                    self.assertNotIn(guest["disk"], disks)
                    disks.add(guest["disk"])
                    nics = xml.findall("devices/interface")
                    appliance = role in ("a", "b")
                    self.assertEqual(len(nics), 5 if appliance else 1)
                    expected = "left" if role == "client" else "right"
                    if not appliance:
                        self.assertEqual(guest["interfaces"][0]["segment"], expected)
                    for nic, spec in zip(nics, guest["interfaces"], strict=True):
                        self.assertEqual(nic.get("type"), "network")
                        self.assertEqual(
                            nic.find("source").get("network"), spec["network"]
                        )
                        self.assertEqual(nic.find("mac").get("address"), spec["mac"])
                        self.assertNotIn(spec["mac"], macs)
                        macs.add(spec["mac"])

    def test_requires_fresh_output_and_explicit_parameters(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            plan = root / "plan"
            args = [
                plan,
                "recette",
                "sns",
                root / "fw.qcow2",
                root / "vm.qcow2",
                4,
                4096,
            ]
            for index, value in (
                (1, "../host"),
                (2, "custom"),
                (3, Path("fw.qcow2")),
                (3, plan / "fw.qcow2"),
                (3, root / "raw.img"),
                (5, True),
                (6, 32),
            ):
                bad = args.copy()
                bad[index] = value
                with self.subTest(value=value), self.assertRaises(ValueError):
                    generate(*bad)
                self.assertFalse(plan.exists())
            generate(*args)
            with self.assertRaises(FileExistsError):
                generate(*args)
            self.assertTrue((plan / "plan.json").is_file())
