# SPDX-License-Identifier: GPL-3.0-only
"""Collecte en lecture seule des politiques IPv4/IPv6 FortiOS CMDB."""

import json
import re
from ipaddress import (
    IPv4Address,
    IPv4Network,
    IPv6Address,
    IPv6Network,
    collapse_addresses,
    summarize_address_range,
)
from itertools import product
from urllib.parse import urlencode

import engine
from vendors import unique

PAGE_SIZE = 200
MAX_PAGES = 100
MAX_GROUP_DEPTH = 64
PORT_RANGE = re.compile(r"[0-9]{1,5}(?:-[0-9]{1,5})?")
POLICY_FLAGS = (
    "internet-service",
    "internet-service-src",
    "internet-service6",
    "internet-service6-src",
    "srcaddr-negate",
    "dstaddr-negate",
    "srcaddr6-negate",
    "dstaddr6-negate",
    "service-negate",
    "nat",
    "nat64",
    "nat46",
    "nat66",
    "ippool",
    "match-vip-only",
    "utm-status",
    "sgt-check",
    "inbound",
    "outbound",
    "captive-portal-exempt",
    "auth-path",
    "radius-mac-auth-bypass",
)
POLICY_MATCH_FIELDS = (
    "users",
    "groups",
    "fsso-groups",
    "devices",
    "device-groups",
    "src-vendor-mac",
    "ztna-ems-tag",
    "ztna-geo-tag",
    "ztna-tags",
    "srcaddr6-exclude",
    "srcaddr-exclude",
    "dstaddr6-exclude",
    "dstaddr-exclude",
    "internet-service-name",
    "internet-service-id",
    "internet-service-group",
    "internet-service-src-name",
    "internet-service-src-id",
    "internet-service-src-group",
    "internet-service-custom",
    "internet-service-custom-group",
    "internet-service-src-custom",
    "internet-service-src-custom-group",
    "identity-based-route",
    "vpntunnel",
    "sgt",
)


def _error(message):
    return ValueError(f"FortiGate : {message}")


def _name(value):
    return (
        isinstance(value, str)
        and 0 < len(value) <= 160
        and value.isprintable()
        and value == value.strip()
    )


def _references(values, field):
    if not isinstance(values, list) or not all(
        isinstance(value, dict) and _name(value.get("name")) for value in values
    ):
        raise _error(f"liste de références {field} invalide")
    return [value["name"] for value in values]


def _options(options):
    fields = {"vdom", "src_interfaces", "dst_interfaces"}
    if not isinstance(options, dict) or options.keys() - fields:
        raise _error("options inconnues ou invalides")
    vdom = options.get("vdom", "root")
    if not isinstance(vdom, str) or not re.fullmatch(
        r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,30}", vdom
    ):
        raise _error("nom de VDOM invalide")
    if ("src_interfaces" in options) != ("dst_interfaces" in options):
        raise _error(
            "les deux listes d’interfaces sont requises pour limiter le chemin"
        )
    if "src_interfaces" not in options:
        return vdom, None
    paths = []
    for field in ("src_interfaces", "dst_interfaces"):
        names = options[field]
        if (
            not isinstance(names, list)
            or not 1 <= len(names) <= 64
            or not all(_name(name) and name != "any" for name in names)
            or len(set(names)) != len(names)
        ):
            raise _error(f"option {field} invalide")
        paths.append(set(names))
    return vdom, paths


class _Cmdb:
    """Vérifie les enveloppes et borne la pagination de chaque table."""

    def __init__(self, client, vdom):
        if not isinstance(client.secret, str) or not re.fullmatch(
            r"[A-Za-z0-9._~+/-]+=*", client.secret
        ):
            raise _error("jeton API absent ou invalide")
        self.client = client
        self.vdom = vdom
        self.headers = {
            "Accept": "application/json",
            "Authorization": f"Bearer {client.secret}",
        }

    def table(self, endpoint, key="name"):
        records = {}
        start = 0
        revision = None
        expected = 0
        for page in range(MAX_PAGES):
            query = urlencode({"vdom": self.vdom, "start": start, "count": PAGE_SIZE})
            path = f"/api/v2/cmdb/{endpoint}?{query}"
            raw = self.client.request("GET", path, headers=self.headers)
            try:
                reply = json.loads(raw, object_pairs_hook=unique)
            except ValueError, RecursionError:
                raise _error(f"réponse JSON invalide pour {endpoint}") from None
            if (
                not isinstance(reply, dict)
                or reply.get("status") != "success"
                or reply.get("http_status") != 200
                or reply.get("vdom") != self.vdom
                or reply.get("http_method", "GET") != "GET"
                or type(reply.get("limit_reached")) is not bool
                or not isinstance(reply.get("results"), list)
            ):
                raise _error(f"enveloppe CMDB invalide pour {endpoint}")
            reported_revision = reply.get("revision")
            if page == 0:
                revision = reported_revision
            elif revision != reported_revision:
                raise _error(f"révision modifiée pendant la lecture de {endpoint}")
            for item in reply["results"]:
                value = item.get(key) if isinstance(item, dict) else None
                if key == "policyid":
                    valid = type(value) is int and 0 < value <= 4294967295
                else:
                    valid = _name(value)
                if not valid or value in records:
                    raise _error(
                        f"clé de table absente, invalide ou dupliquée pour {endpoint}"
                    )
                records[value] = item
            # Certains FortiOS annoncent la taille totale sans lever limit_reached.
            for field in ("size", "matched_count"):
                count = reply.get(field, 0)
                if type(count) is not int or count < 0:
                    raise _error(f"compteur CMDB invalide pour {endpoint}")
                expected = max(expected, count)
            if not reply["limit_reached"] and expected <= len(records):
                return records
            next_start = reply.get("next_idx")
            if (
                type(next_start) is not int
                or not reply["results"]
                or next_start != start + len(reply["results"])
            ):
                raise _error(f"curseur de pagination incohérent pour {endpoint}")
            start = next_start
        raise _error(f"limite de pagination atteinte pour {endpoint}")


def _address(obj, family):
    net_type = IPv4Network if family == 4 else IPv6Network
    addr_type = IPv4Address if family == 4 else IPv6Address
    kind = obj.get("type")
    if family == 4 and kind == "ipmask":
        words = obj.get("subnet", "")
        if not isinstance(words, str) or len(words.split()) != 2:
            raise _error("sous-réseau IPv4 invalide")
        address, mask = words.split()
        network = net_type((address, mask), strict=True)
        if str(network.netmask) != mask:
            raise _error("masque IPv4 invalide")
        return (network,)
    if family == 6 and kind == "ipprefix":
        prefix = obj.get("ip6")
        if not isinstance(prefix, str) or "/" not in prefix or "%" in prefix:
            raise _error("préfixe IPv6 invalide")
        return (net_type(prefix, strict=True),)
    if kind == "iprange":
        first, last = obj.get("start-ip"), obj.get("end-ip")
        if not all(
            isinstance(value, str) and "%" not in value for value in (first, last)
        ):
            raise _error("bornes de plage IP invalides")
        return tuple(summarize_address_range(addr_type(first), addr_type(last)))
    raise _error("type d’adresse hors modèle")


def _service(obj):
    if (
        obj.get("proxy", "disable") != "disable"
        or obj.get("app-service-type", "disable") != "disable"
        or obj.get("fqdn", "")
        or obj.get("iprange", "") not in ("", "0.0.0.0")
        or obj.get("sctp-portrange", "")
        or obj.get("udplite-portrange", "")
    ):
        raise _error(
            "service avec proxy, application, adresse ou transport hors modèle"
        )
    protocol = obj.get("protocol")
    if protocol == "IP":
        number = obj.get("protocol-number", 0)
        if type(number) is int and number in (0, 6, 17):
            return (({0: "any", 6: "tcp", 17: "udp"}[number], "any"),)
    elif protocol in ("TCP/UDP/SCTP", "TCP/UDP/UDP-Lite/SCTP"):
        ranges = []
        for proto in ("tcp", "udp"):
            value = obj.get(f"{proto}-portrange", "")
            if not isinstance(value, str):
                raise _error("plages de ports invalides")
            for item in value.split():
                port, separator, source = item.partition(":")
                if separator and source not in ("1-65535", "0-65535"):
                    raise _error("filtrage du port source hors modèle")
                if not PORT_RANGE.fullmatch(port):
                    raise _error("plage de ports invalide")
                low, _, high = port.partition("-")
                first, last = int(low), int(high or low)
                if not 0 <= first <= last <= 65535:
                    raise _error("plage de ports invalide")
                if first == last == 0:
                    continue
                ranges.append((proto, max(1, first), last))
        if ranges:
            return tuple(_merge_ports(ranges))
    raise _error("protocole ou service hors modèle")


def _merge_ports(ranges):
    merged = []
    for proto, first, last in sorted(ranges):
        if merged and merged[-1][0] == proto and first <= merged[-1][2] + 1:
            _, first, previous_last = merged.pop()
            last = max(last, previous_last)
        merged.append((proto, first, last))
    for proto, first, last in merged:
        port = str(first) if first == last else f"{first}-{last}"
        yield proto, port


class _Objects:
    """Résout les références locales et mémorise uniquement les objets utilisés."""

    def __init__(self, api, tables, decode):
        self.items = api.table(tables[0])
        self.groups = api.table(tables[1])
        if self.items.keys() & self.groups.keys():
            raise _error("noms ambigus entre objets et groupes")
        self.decode = decode
        self.cache = {}

    def resolve(self, names, active=frozenset()):
        values = {}
        for name in names:
            if name in active or len(active) >= MAX_GROUP_DEPTH:
                raise _error("cycle ou profondeur excessive dans un groupe")
            if name not in self.cache:
                if name in self.items:
                    self.cache[name] = self.decode(self.items[name])
                elif name in self.groups:
                    group = self.groups[name]
                    if (
                        group.get("exclude", "disable") != "disable"
                        or group.get("exclude-member")
                        or group.get("proxy", "disable") != "disable"
                    ):
                        raise _error("groupe avec exclusion ou proxy hors modèle")
                    members = _references(group.get("member"), "member")
                    if not members:
                        raise _error("groupe vide hors modèle")
                    self.cache[name] = self.resolve(members, active | {name})
                else:
                    raise _error("référence inconnue ou VIP hors modèle")
            values.update(dict.fromkeys(self.cache[name]))
            if len(values) > engine.MAX_RULES:
                raise _error("expansion de groupe trop volumineuse")
        return tuple(values)


def _for_path(policy, paths):
    interfaces = [
        set(_references(policy.get(field), field)) for field in ("srcintf", "dstintf")
    ]
    if any(not names for names in interfaces):
        raise _error("politique sans interface")
    if paths is None:
        if not all("any" in names for names in interfaces):
            raise _error("interfaces nommées : un chemin explicite est requis")
        return True
    return all(
        "any" in names or bool(names & path)
        for names, path in zip(interfaces, paths, strict=True)
    )


def _policy_fields(policy):
    for field in POLICY_FLAGS:
        if policy.get(field, "disable") != "disable":
            raise _error(f"critère ou effet {field} hors modèle")
    for field in POLICY_MATCH_FIELDS:
        if policy.get(field):
            raise _error(f"critère {field} hors modèle")
    if policy.get("schedule") != "always":
        raise _error("horaire différent de always")
    action = policy.get("action")
    status = policy.get("status")
    log = policy.get("logtraffic")
    if action not in ("accept", "deny") or status not in ("enable", "disable"):
        raise _error("action ou état hors modèle")
    if log not in ("all", "utm", "disable"):
        raise _error("mode de journalisation inconnu")
    return {
        "action": "allow" if action == "accept" else "deny",
        "enabled": status == "enable",
        "log": log == "all",
        "owner": "",
    }


def _policy_rules(policy, api, addresses, services):
    fields = _policy_fields(policy)
    names = _references(policy.get("service"), "service")
    ports = services.resolve(names)
    if not ports:
        raise _error("politique sans service")
    if ("any", "any") in ports:
        ports = (("any", "any"),)
    for family, suffix in ((4, ""), (6, "6")):
        src = _references(policy.get("srcaddr" + suffix, []), "srcaddr" + suffix)
        dst = _references(policy.get("dstaddr" + suffix, []), "dstaddr" + suffix)
        if not src and not dst:
            continue
        if not src or not dst:
            raise _error("politique avec une seule extrémité pour une famille IP")
        if family not in addresses:
            addresses[family] = _Objects(
                api,
                ("firewall/address" + suffix, "firewall/addrgrp" + suffix),
                lambda obj, version=family: _address(obj, version),
            )
        sources = list(collapse_addresses(addresses[family].resolve(src)))
        destinations = list(collapse_addresses(addresses[family].resolve(dst)))
        for source, destination, (proto, port) in product(sources, destinations, ports):
            yield {
                **fields,
                "src": str(source),
                "dst": str(destination),
                "proto": proto,
                "port": port,
            }


def fetch(client, options):
    """Lit un VDOM et préserve l’ordre CMDB, y compris pour les règles développées."""
    vdom, paths = _options(options)
    api = _Cmdb(client, vdom)
    policies = api.table("firewall/policy", key="policyid")
    services = None
    addresses = {}
    rules = []
    for policy_id, policy in policies.items():
        try:
            if not _for_path(policy, paths):
                continue
            if services is None:
                services = _Objects(
                    api, ("firewall.service/custom", "firewall.service/group"), _service
                )
            expanded = []
            for rule in _policy_rules(policy, api, addresses, services):
                if len(rules) + len(expanded) >= engine.MAX_RULES:
                    raise _error("trop de règles après expansion")
                expanded.append(rule)
            if not expanded:
                raise _error("politique sans famille IP complète")
        except ValueError as exc:
            detail = str(exc).removeprefix("FortiGate : ")
            raise _error(f"politique {policy_id} : {detail}") from None
        # Le suffixe d'expansion appartient à ClairFlux, pas à l'identifiant CMDB.
        origin = {"vendor": "FortiGate", "number": str(policy_id)}
        name = policy.get("name")
        if _name(name):
            origin["ref"] = name
        for index, rule in enumerate(expanded, start=1):
            rule_id = str(policy_id) if len(expanded) == 1 else f"{policy_id}:{index}"
            rules.append(
                {**rule, "device": client.device, "id": rule_id, "origin": origin}
            )
    return engine.normalize(rules)
