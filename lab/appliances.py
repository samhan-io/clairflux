# SPDX-License-Identifier: GPL-3.0-only
"""Générer le plan hors ligne d'une paire d'appliances KVM/libvirt."""

import argparse
import hashlib
import json
import re
from pathlib import Path
from xml.etree import ElementTree as ET

VENDORS = ("fortigate", "panos", "bigip", "sns")
SEGMENTS = ("mgmt", "left", "right", "ha1", "ha2")
GUESTS = {
    "a": SEGMENTS,
    "b": SEGMENTS,
    "client": ("left",),
    "serveur": ("right",),
}


def _xml(path, node):
    ET.indent(node)
    ET.ElementTree(node).write(path, encoding="utf-8", xml_declaration=True)


def _network(name, bridge):
    # Sans adresse hôte, DHCP, DNS, interface physique ni règle forward.
    root = ET.Element("network")
    ET.SubElement(root, "name").text = name
    ET.SubElement(root, "bridge", name=bridge, stp="off")
    ET.SubElement(root, "dns", enable="no")
    return root


def _domain(name, disk, vcpus, memory, attachments):
    root = ET.Element("domain", type="kvm")
    ET.SubElement(root, "name").text = name
    ET.SubElement(root, "memory", unit="MiB").text = str(memory)
    ET.SubElement(root, "vcpu").text = str(vcpus)
    os = ET.SubElement(root, "os")
    ET.SubElement(os, "type", arch="x86_64", machine="pc").text = "hvm"
    ET.SubElement(os, "boot", dev="hd")
    ET.SubElement(root, "cpu", mode="host-passthrough")
    devices = ET.SubElement(root, "devices")
    storage = ET.SubElement(devices, "disk", type="file", device="disk")
    ET.SubElement(storage, "driver", name="qemu", type="qcow2")
    ET.SubElement(storage, "source", file=str(disk))
    ET.SubElement(storage, "target", dev="vda", bus="virtio")
    for item in attachments:
        nic = ET.SubElement(devices, "interface", type="network")
        ET.SubElement(nic, "source", network=item["network"])
        ET.SubElement(nic, "mac", address=item["mac"])
        ET.SubElement(nic, "model", type="virtio")
    ET.SubElement(devices, "serial", type="pty")
    ET.SubElement(devices, "console", type="pty")
    ET.SubElement(devices, "graphics", type="vnc", port="-1", listen="127.0.0.1")
    return root


def generate(output, lab_id, vendor, appliance_image, linux_image, vcpus, memory):
    """Écrire des artefacts uniquement dans un répertoire neuf et retourner le plan."""
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,19}", lab_id):
        raise ValueError("Identifiant de labo invalide.")
    if vendor not in VENDORS:
        raise ValueError("Constructeur inconnu.")
    if type(vcpus) is not int or type(memory) is not int or vcpus < 1 or memory < 512:
        raise ValueError("Ressources de l’appliance invalides.")
    images = [Path(p) for p in (appliance_image, linux_image)]
    if not all(p.is_absolute() and p.suffix.lower() == ".qcow2" for p in images):
        raise ValueError("Fournir deux chemins absolus vers des images QCOW2 locales.")
    output = Path(output).resolve()
    if any(p.resolve().is_relative_to(output) for p in images):
        raise ValueError(
            "Les images de base doivent se trouver hors du répertoire généré."
        )
    output.mkdir()

    label = f"cf-{lab_id}-{vendor}"
    token = hashlib.sha256(label.encode("ascii")).hexdigest()
    networks = {}
    for i, segment in enumerate(SEGMENTS, 1):
        name, bridge = f"{label}-{segment}", f"cf{token[:9]}{i}"
        xml = f"net-{segment}.xml"
        _xml(output / xml, _network(name, bridge))
        networks[segment] = {"name": name, "bridge": bridge, "xml": xml}
    guests = {}
    for i, (role, segments) in enumerate(GUESTS.items(), 1):
        is_appliance = role in ("a", "b")
        name, disk, xml = f"{label}-{role}", output / f"{role}.qcow2", f"{role}.xml"
        attachments = [
            {
                "segment": segment,
                "network": networks[segment]["name"],
                "mac": f"02:cf:{token[:2]}:{token[2:4]}:{i:02x}:{j:02x}",
            }
            for j, segment in enumerate(segments, 1)
        ]
        _xml(
            output / xml,
            _domain(
                name,
                disk,
                vcpus if is_appliance else 1,
                memory if is_appliance else 1024,
                attachments,
            ),
        )
        guests[role] = {
            "name": name,
            "xml": xml,
            "base": str(images[0 if is_appliance else 1]),
            "disk": str(disk),
            "interfaces": attachments,
        }
    plan = {"vendor": vendor, "networks": networks, "guests": guests}
    (output / "plan.json").write_text(
        json.dumps(plan, indent=2) + "\n", encoding="utf-8"
    )
    return plan


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--id", required=True)
    parser.add_argument("--vendor", choices=VENDORS, required=True)
    parser.add_argument("--appliance-image", type=Path, required=True)
    parser.add_argument("--linux-image", type=Path, required=True)
    parser.add_argument("--vcpus", type=int, required=True)
    parser.add_argument("--memory-mib", type=int, required=True)
    args = parser.parse_args()
    try:
        generate(
            args.out,
            args.id,
            args.vendor,
            args.appliance_image,
            args.linux_image,
            args.vcpus,
            args.memory_mib,
        )
    except (OSError, ValueError) as error:
        parser.exit(1, f"Plan refusé · {error}\n")
    print(args.out / "plan.json")


if __name__ == "__main__":
    main()
