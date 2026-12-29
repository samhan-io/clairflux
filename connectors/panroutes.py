# SPDX-License-Identifier: GPL-3.0-only
"""Table active du routeur virtuel PAN-OS classique via l'API XML."""

import re
from datetime import UTC, datetime
from ipaddress import ip_address, ip_network
from urllib.parse import urlencode
from xml.etree.ElementTree import ParseError

from defusedxml.common import DefusedXmlException
from defusedxml.ElementTree import fromstring

import engine
from routing import MAX_ROUTES
from vendors import check, fields

from .panos import _children

_PROTOCOLS = {
    "C": "connected",
    "H": "connected",
    "S": "static",
    "B": "bgp",
    "O": "ospf",
    "Oi": "ospf",
    "Oo": "ospf",
    "O1": "ospf",
    "O2": "ospf",
}


def _entries(raw):
    """Contrôler l'enveloppe et les compteurs avant tout filtrage."""
    try:
        root = fromstring(raw, forbid_dtd=True)
    except ParseError, DefusedXmlException:
        raise ValueError("Réponse XML de routage invalide.") from None
    check(root.tag == "response" and root.get("status") == "success")
    check(len(root) == 1 and root[0].tag == "result")
    result = root[0]
    entries = result.findall("entry")
    legends = result.findall("flags")
    check(len(legends) <= 1 and not any(len(item) for item in legends))
    check(len(result) == len(entries) + len(legends))
    for key in ("count", "total-count"):
        check(result.get(key, str(len(entries))) == str(len(entries)))
    return entries


def _route(entry, vr, gateways):
    """Ne pas confondre une route locale avec un transit via une passerelle."""
    nodes = _children(entry)
    fields(
        nodes,
        "virtual-router destination nexthop flags",
        "metric age interface next-as",
    )
    check(all(not len(node) and not node.attrib for node in nodes.values()))
    values = {k: (v.text or "").strip() for k, v in nodes.items()}
    check(values["virtual-router"] == vr)
    flag = "".join(values["flags"].split())
    check(re.fullmatch(r"A?\??(?:C|H|S|B|R|O[io12]?)~?E?", flag))
    if not flag.startswith("A"):
        return None
    code = flag[1:].removesuffix("E").removesuffix("~")
    check(code in _PROTOCOLS, "Route active récursive ou protocole non représentable.")
    destination = values["destination"]
    check("%" not in destination and re.fullmatch(r".+/[0-9]{1,3}", destination))
    prefix = ip_network(destination)
    raw = values["nexthop"]
    check("%" not in raw)
    hop = ip_address(raw)
    check(hop.version == prefix.version)
    if code in ("C", "H"):
        check(hop.is_unspecified or hop in prefix)
        check(code != "H" or prefix.prefixlen == prefix.max_prefixlen)
        target = None
    else:
        check(
            not hop.is_unspecified and not hop.is_multicast and str(hop) in gateways,
            "Prochain saut PAN-OS absent de gateways ou invalide.",
        )
        target = gateways[str(hop)]
    return {"prefix": str(prefix), "next_hop": target, "protocol": _PROTOCOLS[code]}


def fetch(client, options):
    """Lire les routes d'un seul routeur virtuel et dater la réception en UTC."""
    fields(options, "virtual_router gateways", "target")
    vr = options["virtual_router"]
    check(isinstance(vr, str) and re.fullmatch(r"[a-zA-Z0-9_.-]{1,63}", vr))
    gateways = options["gateways"]
    check(isinstance(gateways, dict))
    for ip, name in gateways.items():
        check(isinstance(ip, str) and "%" not in ip and str(ip_address(ip)) == ip)
        check(engine._label(name, "gateway") == name and name != client.device)
    cmd = f"<show><routing><route><virtual-router>{vr}</virtual-router></route></routing></show>"
    query = urlencode({"type": "op", "cmd": cmd})
    if "target" in options:
        serial = options["target"]
        check(isinstance(serial, str) and re.fullmatch(r"[a-zA-Z0-9-]{1,64}", serial))
        query += "&target=" + serial
    raw = client.request("GET", f"/api/?{query}", headers={"X-PAN-KEY": client.secret})
    stamp = datetime.now(UTC).isoformat()
    rows = []
    seen = set()
    for entry in _entries(raw):
        row = _route(entry, vr, gateways)
        if row is None:
            continue
        key = row["prefix"], row["next_hop"]
        check(key not in seen and len(rows) < MAX_ROUTES)
        seen.add(key)
        rows.append(dict(row, device=client.device, observed_at=stamp))
    check(rows, "Aucune route active.")
    return rows
