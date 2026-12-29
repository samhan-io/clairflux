# SPDX-License-Identifier: GPL-3.0-only
"""Read a standalone Azure Firewall Policy. Reject incomplete views and inheritance."""

import json
import re
from ipaddress import IPv4Network
from itertools import product

import engine

VERSION = "?api-version=2026-03-01"


def ordered(items):
    if not isinstance(items, list) or not items:
        raise ValueError("Collection absente.")
    priorities = [i["priority"] for i in items]
    if any(type(p) is not int or not 100 <= p <= 65000 for p in priorities) or len(
        set(priorities)
    ) != len(items):
        raise ValueError("Priorité ambiguë.")
    return sorted(items, key=lambda i: i["priority"])


def address(name):
    if name == "*":
        return "any"
    if not isinstance(name, str):
        raise ValueError("IP attendue.")
    return str(IPv4Network(name))


def fetch(client, options):
    """Match the policy references against all returned groups before expanding rules."""
    resource = options["policy"]
    if set(options) != {"policy"} or not re.fullmatch(
        r"/subscriptions/[a-fA-F0-9-]{36}/resourceGroups/[\w.-]+/providers/Microsoft[.]Network/firewallPolicies/[\w.-]+",
        resource,
    ):
        raise ValueError("Identifiant ARM invalide.")

    def get(path):
        return json.loads(
            client.request(
                "GET", path + VERSION, {"Authorization": "Bearer " + client.secret}
            )
        )

    policy = get(resource)
    props = policy["properties"]
    if props.get("basePolicy") or props["provisioningState"] != "Succeeded":
        raise ValueError("Politique héritée ou en cours de modification.")
    refs = {ref["id"].lower() for ref in props["ruleCollectionGroups"]}
    page = get(resource + "/ruleCollectionGroups")
    groups = page["value"]
    if (
        page.get("nextLink")
        or len(refs) != len(groups)
        or refs != {g["id"].lower() for g in groups}
    ):
        raise ValueError("Liste de groupes incomplète.")
    rows = []
    for group in ordered([g["properties"] for g in groups]):
        if group["provisioningState"] != "Succeeded":
            raise ValueError("Groupe indisponible.")
        for collection in ordered(group["ruleCollections"]):
            if collection["ruleCollectionType"] != "FirewallPolicyFilterRuleCollection":
                raise ValueError("Collection NAT hors modèle.")
            action = {"Allow": "allow", "Deny": "deny"}[collection["action"]["type"]]
            for rule in collection["rules"]:
                if rule["ruleType"] != "NetworkRule" or any(
                    rule.get(k)
                    for k in (
                        "destinationFqdns",
                        "sourceIpGroups",
                        "destinationIpGroups",
                    )
                ):
                    raise ValueError(
                        "Seules les règles réseau avec adresses IP sont acceptées."
                    )
                fields = [
                    rule[key]
                    for key in (
                        "sourceAddresses",
                        "destinationAddresses",
                        "ipProtocols",
                        "destinationPorts",
                    )
                ]
                if any(not isinstance(f, list) or not f for f in fields):
                    raise ValueError("Règle vide.")
                for n, (src, dst, proto, port) in enumerate(product(*fields), 1):
                    if len(rows) >= engine.MAX_RULES:
                        raise ValueError("Trop de règles.")
                    rows.append(
                        {
                            "device": client.device,
                            "id": f"{group['priority']}/{collection['priority']}/{rule['name']}/{n}",
                            "src": address(src),
                            "dst": address(dst),
                            "proto": {"TCP": "tcp", "UDP": "udp", "Any": "any"}[proto],
                            "port": "any" if port == "*" else port,
                            "action": action,
                            "enabled": True,
                            "log": False,
                            "owner": "",
                        }
                    )
    if get(resource)["etag"] != policy["etag"]:
        raise ValueError("Politique modifiée pendant la collecte.")
    return rows
