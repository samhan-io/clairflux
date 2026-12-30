# SPDX-License-Identifier: GPL-3.0-only
"""Lecture RESTCONF d'une ACL IPv4 étendue nommée, modèle IOS XE 17.12.1."""

import json
import re
from base64 import b64encode
from ipaddress import IPv4Address, IPv4Network

from engine import MAX_RULES
from vendors import check, fields, rule, unique

_ROOT = "Cisco-IOS-XE-acl:extended"
_SRC = ("any", "host-address", "ipv4-address", "mask")
_DST = ("dst-any", "dst-host-address", "dest-ipv4-address", "dest-mask")
_PORTS = ("dst-eq", "dst-range1", "dst-range2")


def _network(ace, keys):
    """Un masque générique contigu représente les bits de poids faible ignorés."""
    any_key, host, address, mask = keys
    present = ace.keys() & set(keys)
    if present == {any_key}:
        check(ace[any_key] == [None])
        return "any"
    if present == {host}:
        check(isinstance(ace[host], str))
        return str(IPv4Address(ace[host]))
    check(present == {address, mask} and all(isinstance(ace[k], str) for k in present))
    wildcard = int(IPv4Address(ace[mask]))
    check(wildcard & (wildcard + 1) == 0)
    return str(IPv4Network((IPv4Address(ace[address]), 32 - wildcard.bit_length())))


def _port(ace):
    present = ace.keys() & set(_PORTS)
    if not present:
        return "any"
    check(ace["protocol"] != "ip")
    check(all(type(ace[k]) is int and 1 <= ace[k] <= 65535 for k in present))
    if present == {"dst-eq"}:
        return str(ace["dst-eq"])
    check(
        present == {"dst-range1", "dst-range2"}
        and ace["dst-range1"] <= ace["dst-range2"]
    )
    return f"{ace['dst-range1']}-{ace['dst-range2']}"


def _parse(entry, name, device):
    fields(entry, "name access-list-seq-rule")
    entries = entry["access-list-seq-rule"]
    check(
        entry["name"] == name
        and isinstance(entries, list)
        and 1 <= len(entries) <= MAX_RULES
    )
    ordered = {}
    for item in entries:
        fields(item, "sequence", "ace-rule remark")
        seq = item["sequence"]
        check(isinstance(seq, str) and re.fullmatch(r"[1-9][0-9]{0,9}", seq))
        number = int(seq)
        check(number <= 2147483647 and number not in ordered and len(item) == 2)
        if "remark" in item:
            check(isinstance(item["remark"], str) and 1 <= len(item["remark"]) <= 100)
            ordered[number] = None
            continue
        ace = item["ace-rule"]
        fields(
            ace,
            "action protocol",
            " ".join((*_SRC, *_DST, *_PORTS, "log", "log-input")),
        )
        check(
            ace["action"] in ("permit", "deny")
            and ace["protocol"] in ("ip", "tcp", "udp")
        )
        logs = ace.keys() & {"log", "log-input"}
        check(len(logs) <= 1 and all(ace[k] == [None] for k in logs))
        row = rule(
            f"{name}:{seq}",
            "allow" if ace["action"] == "permit" else "deny",
            True,
            bool(logs),
            _network(ace, _SRC),
            _network(ace, _DST),
            ("any" if ace["protocol"] == "ip" else ace["protocol"], _port(ace)),
        )
        ordered[number] = dict(
            row,
            device=device,
            origin={"vendor": "Cisco IOS XE", "number": seq, "ref": name},
        )
    rows = [ordered[n] for n in sorted(ordered) if ordered[n] is not None]
    check(rows)
    return rows


def fetch(client, options):
    """Limiter le GET à une seule liste et contrôler son identité en réponse."""
    fields(options, "acl")
    name = options["acl"]
    check(isinstance(name, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,127}", name))
    user = client.username
    check(
        isinstance(user, str)
        and user.strip()
        and user.isprintable()
        and ":" not in user
    )
    token = b64encode(f"{user}:{client.secret}".encode()).decode("ascii")
    raw = client.request(
        "GET",
        f"/restconf/data/Cisco-IOS-XE-native:native/ip/access-list/{_ROOT}={name}",
        headers={
            "Accept": "application/yang-data+json",
            "Authorization": "Basic " + token,
        },
    )
    data = json.loads(raw, object_pairs_hook=unique)
    fields(data, _ROOT)
    lists = data[_ROOT]
    check(isinstance(lists, list) and len(lists) == 1)
    return _parse(lists[0], name, client.device)
