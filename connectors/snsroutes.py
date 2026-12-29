# SPDX-License-Identifier: GPL-3.0-only
"""Lecture SERVERD des routes statiques configurées et activées sur SNS."""

from datetime import UTC, datetime
from ipaddress import ip_address, ip_network

from defusedxml import ElementTree as ET

import engine
from routing import MAX_ROUTES
from vendors import check, fields, unique

from .stormshield import _query, _session

COMMANDS = {
    "ipv4": (4, "CONFIG NETWORK ROUTE SHOW useclone=0"),
    "ipv6": (6, "CONFIG NETWORK ROUTE IPV6 SHOW"),
}


def _address(value):
    check(isinstance(value, str) and "%" not in value, "IP littérale attendue.")
    return ip_address(value)


def _prefix(value):
    check(isinstance(value, str) and "%" not in value, "Préfixe littéral attendu.")
    return ip_network(value)


def _mapping(options, name):
    entries = options.get(name, {})
    check(
        isinstance(entries, dict) and len(entries) <= MAX_ROUTES, "Options invalides."
    )
    return entries


def _fields(line):
    """Le SDK Stormshield décrit section_line comme une liste de clés XML."""
    check(not (line.text or "").strip())
    check(
        all(
            not len(key)
            and not (key.text or "").strip()
            and not (key.tail or "").strip()
            for key in line
        )
    )
    row = unique((key.attrib["name"].lower(), key.attrib["value"]) for key in line)
    fields(
        row,
        "remote state",
        "address begin end interface gateway color gatewayhaslb protected ipsecbypass comment position",
    )
    check(row["state"] in ("0", "1") and row["remote"])
    return row


def fetch(client, options):
    """Projeter une famille et résoudre les passerelles avec les options locales."""
    fields(options, "gateways", "family gateway_objects networks")
    family = options.get("family", "ipv4")
    check(family in ("ipv4", "ipv6"), "Famille SNS invalide.")
    version, command = COMMANDS[family]
    device = engine._label(client.device, "device")
    gateways = unique(
        (_address(ip), engine._label(name, "next_hop"))
        for ip, name in _mapping(options, "gateways").items()
    )
    gateway_objects = {
        engine._label(name, "gateway_objects"): _address(ip)
        for name, ip in _mapping(options, "gateway_objects").items()
    }
    networks = {
        engine._label(name, "networks"): _prefix(prefix)
        for name, prefix in _mapping(options, "networks").items()
    }

    try:
        with _session(client) as sid:
            sections = _query(client, sid, command, "section_line")
            check(set(sections) == {"staticroutes"}, "Section de routes inattendue.")
            section = sections["staticroutes"]
            check(
                not (section.text or "").strip() and len(section) <= MAX_ROUTES,
                "Table SNS invalide ou trop volumineuse.",
            )
            observed_at = datetime.now(UTC).isoformat()
            rows = {}
            for line in section:
                check(not (line.tail or "").strip())
                row = _fields(line)
                if row["state"] == "0":
                    continue
                check(
                    "begin" not in row
                    and "end" not in row
                    and row.get("gatewayhaslb", "0") == "0"
                    and row.get("ipsecbypass", "0") == "0",
                    "Route SNS hors du modèle ClairFlux.",
                )
                remote = row["remote"]
                if "address" in row:
                    network = _prefix(row["address"])
                else:
                    network = (
                        networks[remote] if remote in networks else _prefix(remote)
                    )
                hop = row["gateway"]
                check(hop.lower() != "blackhole", "Route blackhole non représentable.")
                gateway = (
                    gateway_objects[hop] if hop in gateway_objects else _address(hop)
                )
                check(
                    network.version == gateway.version == version
                    and gateway in gateways
                    and gateways[gateway] != device
                    and network not in rows,
                    "Route SNS ambiguë ou passerelle inconnue.",
                )
                rows[network] = {
                    "device": device,
                    "prefix": str(network),
                    "next_hop": gateways[gateway],
                    "protocol": "static",
                    "observed_at": observed_at,
                }
            return [rows[network] for network in sorted(rows)]
    except ValueError, KeyError, TypeError, ET.ParseError, AttributeError:
        raise ValueError(
            "SNS : session refusée, réponse incomplète ou route statique non représentable."
        ) from None
