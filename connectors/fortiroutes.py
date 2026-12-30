# SPDX-License-Identifier: GPL-3.0-only
"""Collecte HTTPS d’une table de routage active FortiOS Monitor."""

import json
import re
from collections import defaultdict
from datetime import UTC, datetime
from ipaddress import ip_network
from urllib.parse import urlencode

import engine
import fib
import routing
from vendors import check, fields, unique

PROTOCOLS = {
    "connect": "connected",
    "connected": "connected",
    "static": "static",
    "bgp": "bgp",
    "ospf": "ospf",
    "isis": "isis",
}
ECMP_ATTRIBUTES = ("distance", "metric", "priority")


def _options(options, device):
    fields(options, "gateways", "vdom families vdom_links ecmp")
    ecmp = options.get("ecmp", False)
    check(type(ecmp) is bool, "L’option ecmp doit être booléenne.")
    vdom = options.get("vdom", "root")
    check(
        isinstance(vdom, str)
        and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,30}", vdom),
        "Nom de VDOM invalide.",
    )
    families = options.get("families", [4])
    check(
        isinstance(families, list)
        and 1 <= len(families) <= 2
        and all(type(family) is int and family in (4, 6) for family in families)
        and len(set(families)) == len(families),
        "Familles de routes invalides ou dupliquées.",
    )
    gateways = options["gateways"]
    check(isinstance(gateways, dict) and len(gateways) <= routing.MAX_ROUTES)
    names = {engine._label(name, "passerelle") for name in gateways.values()}
    links = options.get("vdom_links", {})
    check(
        isinstance(links, dict) and len(links) <= routing.MAX_ROUTES,
        "Associations inter-VDOM invalides.",
    )
    for interface, peer in links.items():
        check(
            fib._interface(interface).lower() != "null"
            and engine._label(interface, "interface inter-VDOM") == interface
            and engine._label(peer, "équipement inter-VDOM") == peer
            and peer != device,
            "Association inter-VDOM invalide.",
        )
    return vdom, families, fib._mapping(gateways, names, device), links, ecmp


def _snapshot(client, vdom, family, headers):
    query = urlencode({"vdom": vdom, "count": -1})
    path = f"/api/v2/monitor/router/ipv{family}/select?{query}"
    raw = client.request("GET", path, headers=headers)
    stamp = datetime.now(UTC).isoformat(timespec="seconds")
    try:
        data = json.loads(raw, object_pairs_hook=unique)
    except ValueError, RecursionError:
        raise ValueError("Réponse JSON FortiOS Monitor invalide.") from None
    check(
        isinstance(data, dict)
        and data.get("status") == "success"
        and data.get("http_status", 200) == 200
        and data.get("vdom") == vdom
        and data.get("http_method", "GET") == "GET"
        and data.get("path", "router") == "router"
        and data.get("name", f"ipv{family}") == f"ipv{family}"
        and data.get("action", "select") == "select",
        "Enveloppe FortiOS Monitor incohérente.",
    )
    rows = data.get("results")
    check(
        isinstance(rows, list) and 0 < len(rows) <= routing.MAX_ROUTES,
        "Table FortiOS vide, trop grande ou invalide.",
    )
    check(
        data.get("limit_reached", False) is False
        and not {"next", "nextLink", "next_idx", "next_cursor"}.intersection(data)
        and all(
            type(data[key]) is int and data[key] == len(rows)
            for key in ("size", "matched_count", "total", "total_count")
            if key in data
        ),
        "Table FortiOS partielle ou paginée.",
    )
    return rows, stamp, data.get("serial")


def _route(row, family, names, links):
    fields(
        row,
        "gateway interface ip_mask ip_version type",
        "distance install_date is_tunnel_route metric priority tunnel_parent vrf",
    )
    check(
        type(row.get("vrf", 0)) is int
        and row.get("vrf", 0) == 0
        and row.get("is_tunnel_route", False) is False
        and row.get("tunnel_parent", "") == "",
        "Tunnel ou VRF hors périmètre.",
    )
    check(
        all(
            type(row[key]) is int and row[key] >= 0
            for key in ("distance", "install_date", "metric", "priority")
            if key in row
        ),
        "Attribut numérique de route invalide.",
    )
    interface = fib._interface(row["interface"])
    check(interface.lower() != "null", "Interface de rejet hors modèle.")
    literal = row["ip_mask"]
    check(
        isinstance(literal, str)
        and re.fullmatch(r"[0-9A-Fa-f:.]+/[0-9]{1,3}", literal),
        "Préfixe CIDR attendu.",
    )
    prefix = ip_network(literal)
    check(
        type(row["ip_version"]) is int
        and prefix.version == row["ip_version"] == family,
        "Famille de route incohérente.",
    )
    route_type = row["type"]
    check(
        isinstance(route_type, str) and route_type in PROTOCOLS,
        "Protocole hors modèle.",
    )
    protocol = PROTOCOLS[route_type]
    peer = links.get(interface)
    if peer is not None and row["gateway"] == "" and protocol != "connected":
        # Un lien explicitement associé permet un saut sans adresse de passerelle.
        return str(prefix), protocol, peer, interface
    address = fib._address(row["gateway"], family)
    if protocol == "connected":
        check(
            address.is_unspecified and prefix.prefixlen > 0,
            "Route connectée incohérente.",
        )
        if peer is not None:
            return str(prefix), "vdom_transit", peer, interface
        return str(prefix), protocol, None, None
    if peer is not None:
        check(
            not (address.is_multicast or address.is_loopback),
            "Passerelle inter-VDOM invalide.",
        )
        key = (address, interface if family == 6 and address.is_link_local else None)
        check(
            names.get(key, peer) == peer,
            "Passerelle en conflit avec le lien inter-VDOM.",
        )
        return str(prefix), protocol, peer, interface
    target = fib._resolve({"dev": interface, "gateway": row["gateway"]}, family, names)
    return str(prefix), protocol, target, None


def _validate_ecmp(prefix, members, enabled, family):
    """Conserver uniquement les groupes dont les attributs prouvent l’égalité."""
    if len(members) == 1:
        return
    check(enabled, f"Plusieurs chemins pour le préfixe {prefix}.")
    signatures = set()
    targets = set()
    gateways = set()
    for row, protocol, target in members:
        check(
            protocol not in {"connected", "vdom_transit"}
            and target is not None
            and all(key in row for key in ECMP_ATTRIBUTES),
            f"Attributs ECMP incomplets pour {prefix}.",
        )
        signatures.add((protocol, *(row[key] for key in ECMP_ATTRIBUTES)))
        address = fib._address(row["gateway"], family)
        check(
            not address.is_unspecified, f"Passerelle ECMP non renseignée pour {prefix}."
        )
        key = (
            address,
            row["interface"] if family == 6 and address.is_link_local else None,
        )
        check(
            target not in targets and key not in gateways,
            f"Prochains sauts ECMP non distincts pour {prefix}.",
        )
        targets.add(target)
        gateways.add(key)
    check(len(signatures) == 1, f"Protocoles ou coûts ECMP différents pour {prefix}.")


def fetch(client, options):
    """Retourner un relevé valide par famille, ou échouer sans résultat partiel."""
    vdom, families, names, links, ecmp = _options(options, client.device)
    check(
        isinstance(client.secret, str)
        and re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", client.secret),
        "Jeton FortiOS invalide.",
    )
    headers = {"Accept": "application/json", "Authorization": f"Bearer {client.secret}"}
    routes = []
    serials = set()
    for family in families:
        rows, stamp, serial = _snapshot(client, vdom, family, headers)
        if serial is not None:
            check(
                isinstance(serial, str) and serial.isalnum(),
                "Numéro de série invalide.",
            )
            serials.add(serial)
            check(len(serials) == 1, "Équipement modifié pendant le relevé.")
        check(
            len(routes) + len(rows) <= routing.MAX_ROUTES, "Limite de routes dépassée."
        )
        groups = defaultdict(list)
        for index, row in enumerate(rows, 1):
            try:
                prefix, protocol, target, link = _route(row, family, names, links)
            except ValueError as error:
                raise ValueError(
                    f"Route FortiOS IPv{family} n°{index} : {error}"
                ) from None
            groups[prefix].append((row, protocol, target))
            result = {
                "device": client.device,
                "prefix": prefix,
                "next_hop": target,
                "protocol": protocol,
                "observed_at": stamp,
            }
            if link is not None:
                result["vdom_link"] = link
            routes.append(result)
        for prefix, members in groups.items():
            _validate_ecmp(prefix, members, ecmp, family)
    return routes
