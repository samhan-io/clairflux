# SPDX-License-Identifier: GPL-3.0-only
"""Lecture iControl REST des VIP LTM et des routes de leur contexte."""

import json
import re
from ipaddress import ip_address, ip_network
from pathlib import Path

import engine
from vendors import check, fields, unique

_TELEMETRY_NAME = "/Common/clairflux-tls"
_TELEMETRY_FILE = Path(__file__).resolve().parents[1] / "examples/clairflux-tls.tcl"


def _get(client, path):
    raw = client.request(
        "GET", "/mgmt/tm/" + path, headers={"X-F5-Auth-Token": client.secret}
    )
    data = json.loads(raw, object_pairs_hook=unique)
    check(isinstance(data, dict) and not data.get("nextLink") and "code" not in data)
    return data


def _items(client, path):
    data = _get(client, path)
    items = data["items"]
    check(isinstance(items, list) and data.get("totalItems", len(items)) == len(items))
    return items


def _name(value):
    check(
        isinstance(value, str)
        and re.fullmatch(r"/[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+", value)
    )
    return value.replace("/", "~")


def _check_virtual_rules(client, virtual):
    """Autoriser uniquement la règle de télémétrie embarquée, après lecture."""
    rules = virtual.get("rules")
    if rules is None or rules == []:
        return
    check(rules == [_TELEMETRY_NAME], "iRule associée non représentable.")
    row = _get(
        client,
        "ltm/rule/" + _name(_TELEMETRY_NAME) + "?$select=fullPath,apiAnonymous",
    )
    body = row.get("apiAnonymous")
    check(
        row.get("fullPath") == _TELEMETRY_NAME and isinstance(body, str),
        "iRule de télémétrie non vérifiable.",
    )
    try:
        expected = _TELEMETRY_FILE.read_bytes().decode("utf-8")
    except OSError, UnicodeError:
        raise ValueError("Référence locale de l’iRule indisponible.") from None
    # Les fins de lignes et le dernier saut peuvent varier à l'import.
    # Comparer tous les autres caractères, commentaires compris.
    check(
        expected
        and body.replace("\r\n", "\n").removesuffix("\n")
        == expected.replace("\r\n", "\n").removesuffix("\n"),
        "Le corps de l’iRule diffère de la version fournie.",
    )


def _domain_id(value):
    check(type(value) is int and 0 <= value <= 65534, "ID de Route Domain invalide.")
    return value


def _domain_suffix(value):
    check(isinstance(value, str))
    address, separator, suffix = value.partition("%")
    if not separator:
        return value, None
    check(re.fullmatch(r"[0-9]{1,5}", suffix), "Suffixe de Route Domain invalide.")
    return address, _domain_id(int(suffix))


def _endpoint(value):
    literal = value.rsplit("/", 1)[-1]
    address, port = literal.rsplit("." if literal.count(":") > 1 else ":", 1)
    check(re.fullmatch(r"[0-9]{1,5}", port) and 0 < int(port) <= 65535)
    return address, int(port)


class _Domains:
    """Interpréter %ID et le domaine implicite de chaque partition."""

    def __init__(self, client, options):
        requested = options["domains"]
        check(isinstance(requested, dict) and requested)
        self.selected = _domain_id(options["route_domain"])
        chassis = engine._label(options["chassis"], "chassis")
        self.targets = {}
        for key, name in requested.items():
            check(isinstance(key, str) and re.fullmatch(r"0|[1-9][0-9]{0,4}", key))
            self.targets[_domain_id(int(key))] = engine._label(name, "device")
        check(
            self.targets.get(self.selected) == client.device
            and len(set(self.targets.values())) == len(self.targets),
            "La correspondance des Route Domains doit désigner un équipement par ID.",
        )
        self.by_id = {}
        by_name = {}
        for row in _items(client, "net/route-domain"):
            domain = _domain_id(row["id"])
            name = row["fullPath"]
            _name(name)
            check(domain not in self.by_id and name not in by_name)
            self.by_id[domain] = row
            by_name[name] = domain
        check(
            self.targets.keys() <= self.by_id.keys(), "Route Domain absent du BIG-IP."
        )
        row = self.by_id[self.selected]
        strict = row.get("strict", "enabled")
        check(strict in ("enabled", "disabled"))
        self.profile = {
            "kind": "bigip",
            "technology": "f5-bigip-ltm",
            "chassis": chassis,
            "route_domain": self.selected,
            "strict_isolation": strict == "enabled",
        }
        parent = row.get("parent")
        check(parent is None or isinstance(parent, str))
        if parent not in (None, "", "none"):
            if not parent.startswith("/"):
                parent = "/" + self.partition(row["fullPath"]) + "/" + parent
            owner = by_name.get(parent)
            check(
                owner in self.targets and owner != self.selected,
                "Le domaine parent doit désigner un autre équipement d’inventaire.",
            )
            self.profile["parent"] = self.targets[owner]
        self.defaults = {}
        for row in _items(client, "auth/partition"):
            partition = row["name"]
            check(isinstance(partition, str) and partition not in self.defaults)
            self.defaults[partition] = _domain_id(row.get("defaultRouteDomain", 0))

    @staticmethod
    def partition(path):
        check(isinstance(path, str) and path.startswith("/") and path.count("/") >= 2)
        return path.split("/")[1]

    def resolve(self, domain, partition):
        if domain is None:
            check(
                partition in self.defaults, "Domaine par défaut de partition inconnu."
            )
            domain = self.defaults[partition]
        check(domain in self.by_id, "Route Domain absent de la réponse iControl REST.")
        return domain


def _address(literal, domains, partition):
    address, scoped = _domain_suffix(literal)
    check(
        domains is not None or scoped is None, "Activer la collecte par Route Domain."
    )
    domain = domains.resolve(scoped, partition) if domains else None
    return ip_address(address), domain


def _network(literal, domains, partition):
    check(isinstance(literal, str))
    address, separator, length = literal.partition("/")
    address, scoped = _domain_suffix(address)
    check(
        domains is not None or scoped is None, "Activer la collecte par Route Domain."
    )
    domain = domains.resolve(scoped, partition) if domains else None
    aliases = {"default": "0.0.0.0/0", "default-inet6": "::/0"}
    check(not separator or address not in aliases)
    prefix = aliases.get(address, address + separator + length)
    return ip_network(prefix), domain


def _routes(client, raw_gateways, domains):
    check(isinstance(raw_gateways, dict))
    gateways = {}
    for literal, target in raw_gateways.items():
        address, scope = _domain_suffix(literal)
        check(domains is not None or scope is None)
        if domains and scope is None:
            scope = domains.selected
        key = (ip_address(address), scope)
        check(key not in gateways, "Passerelle répétée.")
        gateways[key] = engine._label(target, "gateway")
    routes = []
    for row in _items(client, "net/route"):
        partition = row.get("partition", row.get("tmPartition"))
        if domains and partition is None and row.get("fullPath"):
            partition = domains.partition(row["fullPath"])
        prefix, domain = _network(row["network"], domains, partition)
        if domains and domain != domains.selected:
            continue
        check(
            not row.get("pool")
            and not row.get("tmInterface")
            and row.get("blackhole") in (None, False, "disabled"),
            "Seules les routes statiques avec passerelle IP sont prises en charge.",
        )
        address, gateway_domain = _address(row["gw"], domains, partition)
        key = (address, gateway_domain)
        check(
            key in gateways and prefix.version == address.version,
            "Passerelle absente de gateways ou de famille IP différente.",
        )
        target = gateways[key]
        route = {
            "device": client.device,
            "prefix": str(prefix),
            "next_hop": target,
            "protocol": "static",
        }
        if domains and gateway_domain != domain:
            check(
                domains.targets.get(gateway_domain) == target,
                "La passerelle inter-domaines doit désigner le domaine du suffixe.",
            )
            route["context_link"] = f"Passerelle {address}%{gateway_domain}"
        elif domains:
            check(
                target not in domains.targets.values(),
                "Une passerelle vers un autre domaine exige son suffixe %ID.",
            )
        routes.append(route)
    return routes


def fetch(client, options):
    """Lire des services nommés. Aucune découverte de cibles ni requête de modification."""
    fields(options, "virtuals", "gateways chassis route_domain domains")
    context_keys = {"chassis", "route_domain", "domains"}
    context = options.keys() & context_keys
    check(
        not context or context == context_keys,
        "Configuration de Route Domain incomplète.",
    )
    names = options["virtuals"]
    check(
        isinstance(names, list)
        and len(names) <= 128
        and (bool(names) or bool(context))
        and all(isinstance(name, str) for name in names)
        and len(set(names)) == len(names)
    )
    for name in names:
        _name(name)
    domains = _Domains(client, options) if context else None
    result = {"virtuals": [], "routes": [] if "gateways" in options else None}
    if domains:
        result["profile"] = domains.profile
    for name in names:
        vs = _get(client, "ltm/virtual/" + _name(name))
        partition = domains.partition(name) if domains else None
        check(
            vs["fullPath"] == name
            and vs.get("enabled") is True
            and not vs.get("disabled")
        )
        check(
            not any(
                vs.get(key)
                for key in (
                    "policies",
                    "persist",
                    "fallbackPersistence",
                    "vlansEnabled",
                    "ipForward",
                    "reject",
                )
            )
        )
        _check_virtual_rules(client, vs)
        translation = vs.get("sourceAddressTranslation", {})
        mode = translation.get("type", "none")
        check(mode in ("none", "automap", "snat"))
        source_pool = {}
        if mode == "automap":
            source_pool = {"snat": "automap"}
        elif mode == "snat":
            name_snat = translation["pool"]
            snat_pool = _get(client, "ltm/snatpool/" + _name(name_snat))
            check(snat_pool["fullPath"] == name_snat)
            values = snat_pool["members"]
            check(isinstance(values, list) and 1 <= len(values) <= 128)
            addresses = []
            for value in values:
                check(isinstance(value, str))
                address, address_domain = _address(
                    value.rsplit("/", 1)[-1],
                    domains,
                    domains.partition(value if value.startswith("/") else name_snat)
                    if domains
                    else None,
                )
                check(not domains or address_domain == domains.selected)
                addresses.append(str(address))
            source_pool = {"snat": addresses}
        check(
            vs.get("translateAddress") == "enabled"
            and vs.get("translatePort") == "enabled"
        )
        destination = vs["destination"]
        literal, port = _endpoint(destination)
        dest_partition = (
            domains.partition(destination)
            if domains and destination.startswith("/")
            else partition
        )
        address, vip_domain = _address(literal, domains, dest_partition)
        check(
            not domains or vip_domain == domains.selected,
            "VIP hors du Route Domain demandé.",
        )
        version = address.version
        if vs.get("source") is not None:
            source, source_domain = _network(vs["source"], domains, partition)
            check(
                source.prefixlen == 0
                and source.version == version
                and source_domain == vip_domain
            )
        check(
            vs["mask"]
            == (
                "255.255.255.255"
                if version == 4
                else "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
            )
        )
        pool = vs["pool"]
        members = []
        for item in _items(client, "ltm/pool/" + _name(pool) + "/members"):
            member_partition = item.get("partition") or (
                domains.partition(pool) if domains else None
            )
            ip, member_domain = _address(item["address"], domains, member_partition)
            member_port = int(re.split(r"[:.]", item["name"])[-1])
            check(ip.version == version and 1 <= member_port <= 65535)
            state = "unknown"
            if item.get("state") in ("down", "user-down") or item.get("session") in (
                "user-disabled",
                "monitor-disabled",
            ):
                state = "down"
            elif item.get("state") == "up" and item.get("session") in (
                "monitor-enabled",
                "user-enabled",
            ):
                state = "up"
            member = {"ip": str(ip), "port": member_port, "state": state}
            if domains and member_domain != vip_domain:
                check(
                    member_domain in domains.targets,
                    "Domaine du membre absent de domains.",
                )
                member["route_domain"] = member_domain
            members.append(member)
        result["virtuals"].append(
            {
                "device": client.device,
                "id": name,
                "vip": str(address),
                "port": port,
                "proto": vs["ipProtocol"],
                "pool": pool,
                "members": members,
                **source_pool,
            }
        )
    if "gateways" in options:
        result["routes"] = _routes(client, options["gateways"], domains)
    return result
