# SPDX-License-Identifier: GPL-3.0-only
"""Lecture iControl REST des VIP LTM déclarés et de leurs membres."""

import json
import re
from ipaddress import ip_address, ip_network

from vendors import check, fields, unique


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


def _endpoint(value):
    literal = value.rsplit("/", 1)[-1]
    address, port = literal.rsplit("." if literal.count(":") > 1 else ":", 1)
    check("%" not in address and port.isdecimal() and 0 < int(port) <= 65535)
    return str(ip_address(address)), int(port)


def fetch(client, options):
    """Lire des services nommés. Aucune découverte de cibles ni requête de modification."""
    fields(options, "virtuals", "gateways")
    names = options["virtuals"]
    check(
        isinstance(names, list)
        and 1 <= len(names) <= 128
        and len(set(names)) == len(names)
    )
    result = {"virtuals": [], "routes": [] if "gateways" in options else None}
    for name in names:
        vs = _get(client, "ltm/virtual/" + _name(name))
        check(
            vs["fullPath"] == name
            and vs.get("enabled") is True
            and not vs.get("disabled")
        )
        check(
            not any(
                vs.get(key)
                for key in (
                    "rules",
                    "policies",
                    "persist",
                    "fallbackPersistence",
                    "vlansEnabled",
                    "ipForward",
                    "reject",
                )
            )
        )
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
                check(isinstance(value, str) and "%" not in value)
                addresses.append(str(ip_address(value.rsplit("/", 1)[-1])))
            source_pool = {"snat": addresses}
        check(
            vs.get("translateAddress") == "enabled"
            and vs.get("translatePort") == "enabled"
        )
        address, port = _endpoint(vs["destination"])
        version = ip_address(address).version
        check(vs.get("source") in (None, "0.0.0.0/0" if version == 4 else "::/0"))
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
            ip = str(ip_address(item["address"]))
            member_port = int(re.split(r"[:.]", item["name"])[-1])
            check(
                "%" not in ip
                and ip_address(ip).version == version
                and 1 <= member_port <= 65535
            )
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
            members.append({"ip": ip, "port": member_port, "state": state})
        result["virtuals"].append(
            {
                "device": client.device,
                "id": name,
                "vip": address,
                "port": port,
                "proto": vs["ipProtocol"],
                "pool": pool,
                "members": members,
                **source_pool,
            }
        )
    if "gateways" in options:
        gateways = options["gateways"]
        check(isinstance(gateways, dict))
        for route in _items(client, "net/route"):
            gateway = str(ip_address(route["gw"]))
            check(
                gateway in gateways
                and not route.get("pool")
                and route.get("blackhole") in (None, False, "disabled")
                and isinstance(gateways[gateway], str)
                and gateways[gateway].strip()
            )
            literal = {"default": "0.0.0.0/0", "default-inet6": "::/0"}.get(
                route["network"], route["network"]
            )
            prefix = ip_network(literal)
            check(prefix.version == ip_address(gateway).version and "%" not in literal)
            result["routes"].append(
                {
                    "device": client.device,
                    "prefix": str(prefix),
                    "next_hop": gateways[gateway],
                    "protocol": "static",
                }
            )
    return result
