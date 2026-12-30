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


def _prefix(value):
    check(
        isinstance(value, str)
        and "%" not in value
        and re.fullmatch(r".+/[0-9]{1,3}", value)
    )
    return ip_network(value)


def _context_links(rows, device):
    """Indexer les associations par les trois champs observés dans la table."""
    check(isinstance(rows, list) and len(rows) <= MAX_ROUTES)
    links = {}
    for row in rows:
        fields(
            row,
            "prefix observed_next_hop interface next_hop context_link source_zone target_zone",
        )
        prefix = _prefix(row["prefix"])
        observed_next_hop = engine._label(
            row["observed_next_hop"], "observed_next_hop", allow_empty=True
        )
        interface = engine._label(row["interface"], "interface", allow_empty=True)
        key = str(prefix), observed_next_hop, interface
        check(key not in links, "Association de transit inter-VSYS dupliquée.")
        values = {
            field: engine._label(row[field], field)
            for field in ("next_hop", "context_link", "source_zone", "target_zone")
        }
        check(values["next_hop"] != device, "Un transit inter-VSYS exige un pair.")
        check(
            all(
                values[zone].lower() != "any" for zone in ("source_zone", "target_zone")
            ),
            "Les zones External doivent être explicites.",
        )
        links[key] = values
    return links


def _route(entry, vr, gateways, links, matched_links):
    """Associer un transit seulement à une entrée active appariée."""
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
    prefix = _prefix(values["destination"])
    raw = values["nexthop"]
    check("%" not in raw)
    key = str(prefix), raw, values.get("interface", "")
    if link := links.get(key):
        check(key not in matched_links, "Route active inter-VSYS ambiguë.")
        check(
            code in ("C", "S"),
            "Un transit inter-VSYS exige une route active connectée ou statique.",
        )
        if code == "C":
            hop = ip_address(raw)
            check(
                hop.version == prefix.version and (hop.is_unspecified or hop in prefix)
            )
            check(
                key[2], "Une route connectée inter-VSYS exige une interface de sortie."
            )
        matched_links.add(key)
        # Une route connectée au pair ne signifie pas que le VSYS courant
        # peut livrer le flux. Le moteur doit appliquer la politique du pair.
        return {"prefix": str(prefix), "protocol": "static", **link}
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
    fields(options, "virtual_router gateways", "target context_links")
    vr = options["virtual_router"]
    check(isinstance(vr, str) and re.fullmatch(r"[a-zA-Z0-9_.-]{1,63}", vr))
    gateways = options["gateways"]
    check(isinstance(gateways, dict))
    for ip, name in gateways.items():
        check(isinstance(ip, str) and "%" not in ip and str(ip_address(ip)) == ip)
        check(engine._label(name, "gateway") == name and name != client.device)
    links = _context_links(options.get("context_links", []), client.device)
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
    matched_links = set()
    for entry in _entries(raw):
        row = _route(entry, vr, gateways, links, matched_links)
        if row is None:
            continue
        key = row["prefix"], row["next_hop"]
        check(key not in seen and len(rows) < MAX_ROUTES)
        seen.add(key)
        rows.append(dict(row, device=client.device, observed_at=stamp))
    check(
        matched_links == links.keys(),
        "Association inter-VSYS sans route active correspondante.",
    )
    check(rows, "Aucune route active.")
    return rows
