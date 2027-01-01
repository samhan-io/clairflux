# SPDX-License-Identifier: GPL-3.0-only
"""Contrôles de ressources et d'isolation des quatre plans libvirt hors ligne."""

import tempfile
import unittest
from pathlib import Path
from xml.etree import ElementTree as ET

from lab.appliances import GUESTS, SEGMENTS, VENDORS, generate


class ApplianceRoadmapTests(unittest.TestCase):
    def test_resources_segments_and_image_sources_for_every_vendor(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            appliance_image = root / "licensed-appliance.qcow2"
            linux_image = root / "linux-test.qcow2"
            seen_bridges = set()
            for vendor in VENDORS:
                with self.subTest(vendor=vendor):
                    output = root / vendor
                    plan = generate(
                        output,
                        "roadmap",
                        vendor,
                        appliance_image,
                        linux_image,
                        6,
                        12288,
                    )
                    self.assertEqual(set(plan["networks"]), set(SEGMENTS))
                    self.assertEqual(set(plan["guests"]), set(GUESTS))
                    for segment, network in plan["networks"].items():
                        node = ET.parse(output / network["xml"]).getroot()
                        self.assertEqual(node.findtext("name"), network["name"])
                        self.assertEqual(
                            node.find("bridge").get("name"), network["bridge"]
                        )
                        self.assertNotIn(network["bridge"], seen_bridges)
                        seen_bridges.add(network["bridge"])
                        self.assertIsNone(node.find("forward"))
                        self.assertIsNone(node.find("ip"))
                        self.assertEqual(node.find("dns").get("enable"), "no")
                        self.assertEqual(network["xml"], f"net-{segment}.xml")

                    for role, segments in GUESTS.items():
                        guest = plan["guests"][role]
                        node = ET.parse(output / guest["xml"]).getroot()
                        appliance = role in ("a", "b")
                        self.assertEqual(
                            node.findtext("vcpu"), "6" if appliance else "1"
                        )
                        self.assertEqual(
                            node.findtext("memory"), "12288" if appliance else "1024"
                        )
                        expected_image = appliance_image if appliance else linux_image
                        self.assertEqual(Path(guest["base"]), expected_image)
                        self.assertEqual(
                            node.find("devices/disk/source").get("file"), guest["disk"]
                        )
                        nics = node.findall("devices/interface")
                        self.assertEqual(
                            [spec["segment"] for spec in guest["interfaces"]],
                            list(segments),
                        )
                        self.assertEqual(len(nics), len(segments))
                        for nic, spec in zip(nics, guest["interfaces"], strict=True):
                            self.assertEqual(
                                nic.find("source").get("network"),
                                plan["networks"][spec["segment"]]["name"],
                            )
                            self.assertEqual(nic.find("model").get("type"), "virtio")

    def test_generated_networks_and_consoles_are_not_exposed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for vendor in VENDORS:
                output = root / vendor
                plan = generate(
                    output,
                    "isolated",
                    vendor,
                    root / "fw.qcow2",
                    root / "linux.qcow2",
                    2,
                    4096,
                )
                for guest in plan["guests"].values():
                    node = ET.parse(output / guest["xml"]).getroot()
                    graphics = node.find("devices/graphics")
                    self.assertEqual(graphics.get("listen"), "127.0.0.1")
                    self.assertEqual(graphics.get("port"), "-1")
                    self.assertIsNotNone(node.find("devices/serial"))
                    self.assertIsNotNone(node.find("devices/console"))
                    for nic in node.findall("devices/interface"):
                        self.assertEqual(nic.get("type"), "network")
                        address = nic.find("mac").get("address")
                        self.assertEqual(address.split(":")[:2], ["02", "cf"])


if __name__ == "__main__":
    unittest.main()
