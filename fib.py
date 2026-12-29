# SPDX-License-Identifier: GPL-3.0-only
"""Convertir hors ligne les tables main iproute2 en topologie pour revue."""

import argparse
import json
from datetime import datetime
from ipaddress import ip_address, ip_network
from pathlib import Path

import routing

MAX_BYTES = 8 * 1024 * 1024
ROUTE_FIELDS = {
    "dst",
    "type",
    "table",
    "protocol",
    "dev",
    "gateway",
    "scope",
    "prefsrc",
    "flags",
    "metric",
    "pref",
    "nexthops",
}


def _require(ok, message):
    if not ok:
        raise ValueError(message)


def _unique(items):
    result = {}
    for key, value in items:
        _require(key not in result, "Clé JSON répétée.")
        result[key] = value
    return result


def _load(path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    _require(len(raw) <= MAX_BYTES, "Fichier supérieur à 8 Mio.")
    return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique)


def _interface(name):
    _require(
        isinstance(name, str)
        and name
        and name.isprintable()
        and not any(c in name for c in "%/ "),
        "Interface absente ou invalide.",
    )
    return name


def _address(value, family):
    _require(
        isinstance(value, str) and "%" not in value, "Adresse IP littérale attendue."
    )
    address = ip_address(value)
    _require(address.version == family, "Adresse de la mauvaise famille.")
    return address


def _mapping(gateways, devices, device):
    """Les passerelles de portée lien doivent identifier leur interface."""
    _require(isinstance(gateways, dict), "Dictionnaire de passerelles attendu.")
    names = {}
    for key, name in gateways.items():
        _require(
            isinstance(key, str) and name in devices and name != device,
            "Association de passerelle invalide.",
        )
        literal, sep, dev = key.partition("%")
        address = ip_address(literal)
        _require(
            not (address.is_multicast or address.is_unspecified or address.is_loopback),
            "Passerelle non unicast.",
        )
        _require(
            bool(sep) == (address.version == 6 and address.is_link_local),
            "Préciser %interface uniquement pour une passerelle IPv6 locale au lien.",
        )
        index = (address, _interface(dev) if sep else None)
        _require(index not in names, "Passerelle répétée.")
        names[index] = name
    return names


def _resolve(hop, family, names):
    dev = _interface(hop.get("dev"))
    gateway = _address(hop.get("gateway"), family)
    key = (gateway, dev if family == 6 and gateway.is_link_local else None)
    _require(key in names, "Passerelle sans équipement associé.")
    return names[key]


def _parse(row, family, names):
    """Rendre un préfixe et tous ses sauts sans inventer de préférence."""
    _require(
        isinstance(row, dict) and row.keys() <= ROUTE_FIELDS, "Champ de route inconnu."
    )
    table = row.get("table", "main")
    _require(
        (table == "main" or (type(table) is int and table == 254))
        and row.get("type", "unicast") == "unicast",
        "Seules les routes unicast de main sont admises.",
    )
    _require(
        row.get("flags", []) == [] and row.get("pref", "medium") == "medium",
        "Indicateur ou préférence non représentable.",
    )
    metric = row.get("metric", 0)
    _require(type(metric) is int and 0 <= metric < 2**32, "Métrique invalide.")
    if "prefsrc" in row:
        _address(row["prefsrc"], family)
    dst = row.get("dst")
    _require(isinstance(dst, str) and "%" not in dst, "Destination absente ou zonée.")
    if dst == "default":
        dst = "0.0.0.0/0" if family == 4 else "::/0"
    prefix = ip_network(dst, strict=True)
    _require(prefix.version == family, "Préfixe de la mauvaise famille.")
    protocol = row.get("protocol")
    scope = row.get("scope", "global")
    if "gateway" not in row and "nexthops" not in row:
        _interface(row.get("dev"))
        _require(
            protocol in ("kernel", "static")
            and (
                scope == "link"
                or (family == 6 and protocol == "kernel" and scope == "global")
            )
            and prefix.prefixlen > 0,
            "Réseau directement connecté non démontré.",
        )
        return str(prefix), "connected", [None]
    _require(
        protocol in ("bgp", "ospf", "isis", "static") and scope == "global",
        "Protocole ou portée de transit non représentable.",
    )
    if "nexthops" not in row:
        return str(prefix), protocol, [_resolve(row, family, names)]
    hops = row["nexthops"]
    _require(
        not ({"gateway", "dev"} & row.keys())
        and isinstance(hops, list)
        and 1 <= len(hops) <= routing.MAX_ROUTES,
        "Multipath invalide.",
    )
    targets = []
    weights = set()
    for hop in hops:
        _require(
            isinstance(hop, dict)
            and hop.keys() <= {"gateway", "dev", "weight", "flags"}
            and hop.get("flags", []) == [],
            "Saut ECMP non représentable.",
        )
        weight = hop.get("weight", 1)
        _require(type(weight) is int and 1 <= weight <= 256, "Poids ECMP invalide.")
        weights.add(weight)
        targets.append(_resolve(hop, family, names))
    _require(
        len(weights) == 1 and len(set(targets)) == len(targets),
        "Poids inégaux ou sauts ECMP indistinguables.",
    )
    return str(prefix), protocol, targets


def import_fib(topology, device, gateways, observed_at, *, ipv4=None, ipv6=None):
    """Remplacer seulement les familles fournies de l'équipement désigné."""
    base = routing.normalize(topology, [])
    _require(device in base["devices"], "Équipement absent de la topologie.")
    _require(isinstance(observed_at, str), "Horodatage ISO requis.")
    stamp = datetime.fromisoformat(observed_at)
    _require(stamp.tzinfo is not None, "Horodatage ISO avec fuseau requis.")
    names = _mapping(gateways, base["devices"], device)
    tables = {
        family: rows for family, rows in ((4, ipv4), (6, ipv6)) if rows is not None
    }
    _require(tables, "Au moins un instantané est requis.")
    routes = [
        r
        for r in base["routes"]
        if r["device"] != device or ip_network(r["prefix"]).version not in tables
    ]
    for family, rows in tables.items():
        _require(
            isinstance(rows, list) and 0 < len(rows) <= routing.MAX_ROUTES,
            "Table vide, trop grande ou invalide.",
        )
        seen = set()
        for i, row in enumerate(rows, 1):
            try:
                prefix, protocol, targets = _parse(row, family, names)
                _require(
                    prefix not in seen,
                    "Préfixe répété, fournir une seule route active avec nexthops en cas d’ECMP.",
                )
                seen.add(prefix)
                _require(
                    len(routes) + len(targets) <= routing.MAX_ROUTES,
                    "Limite de routes dépassée.",
                )
                routes.extend(
                    {
                        "device": device,
                        "prefix": prefix,
                        "next_hop": target,
                        "protocol": protocol,
                        "observed_at": stamp.isoformat(),
                    }
                    for target in targets
                )
            except ValueError as exc:
                raise ValueError(f"IPv{family}, route {i} — {exc}") from None
    return routing.normalize({**base, "routes": routes}, [])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("topology", "gateways", "output", "ipv4", "ipv6"):
        parser.add_argument(
            "--" + name, type=Path, required=name not in ("ipv4", "ipv6")
        )
    parser.add_argument("--device", required=True)
    parser.add_argument("--observed-at", required=True)
    args = parser.parse_args(argv)
    try:
        snapshots = {}
        for name in ("ipv4", "ipv6"):
            path = getattr(args, name)
            if path:
                snapshots[name] = _load(path)
                _require(isinstance(snapshots[name], list), "Liste de routes attendue.")
        result = import_fib(
            _load(args.topology),
            args.device,
            _load(args.gateways),
            args.observed_at,
            **snapshots,
        )
        payload = (
            json.dumps(result, indent=2, ensure_ascii=False, allow_nan=False).encode(
                "utf-8"
            )
            + b"\n"
        )
        with args.output.open("xb") as stream:
            stream.write(payload)
    except (ValueError, OSError, RecursionError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
