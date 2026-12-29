# SPDX-License-Identifier: GPL-3.0-only
"""Lecture des règles L3 sortantes d’un réseau Cisco Meraki MX."""

import json
import re
from ipaddress import ip_network
from itertools import product

import engine
from vendors import check, fields, unique

NETWORK_ID = re.compile(r"[LN]_[0-9]{1,32}")
WILDCARDS = {4: ("any",), 6: ("any6",)}


def _tokens(value):
    check(isinstance(value, str) and value.isprintable(), "critère texte attendu")
    tokens = [part.strip() for part in value.split(",", engine.MAX_RULES)]
    check(
        len(tokens) <= engine.MAX_RULES and all(tokens),
        "liste de critères vide ou trop longue",
    )
    return tokens


def _addresses(value):
    """Regrouper les critères par famille pour exclure les couples inter-familles."""
    tokens = _tokens(value)
    if len(tokens) == 1 and tokens[0].lower() == "any":
        return WILDCARDS
    result = {4: [], 6: []}
    for token in tokens:
        check(
            re.fullmatch(r"[0-9a-fA-F:.]+(?:/[0-9]{1,3})?", token),
            "adresse IP ou CIDR littéral attendu",
        )
        network = ip_network(token)
        result[network.version].append(str(network))
    return result


def _ports(value):
    tokens = _tokens(value)
    if len(tokens) == 1 and tokens[0].lower() == "any":
        return ("any",)
    check(
        len(tokens) == 1 or all(re.fullmatch(r"[0-9]{1,5}", p) for p in tokens),
        "liste de ports simples ou plage unique attendue",
    )
    return tuple(engine._format_ports(engine._ports(port)) for port in tokens)


def _row(device, identifier, source, destination, protocol, port, action, log):
    return {
        "device": device,
        "id": identifier,
        "src": source,
        "dst": destination,
        "proto": protocol,
        "port": port,
        "action": action,
        "enabled": True,
        "log": log,
        "owner": "",
    }


def fetch(client, options):
    """Collecter une liste complète et préserver la première règle qui correspond."""
    fields(options, "network_id")
    network_id = options["network_id"]
    check(
        isinstance(network_id, str) and NETWORK_ID.fullmatch(network_id),
        "identifiant de réseau Meraki invalide",
    )
    raw = client.request(
        "GET",
        f"/api/v1/networks/{network_id}/appliance/firewall/l3FirewallRules",
        headers={"X-Cisco-Meraki-API-Key": client.secret},
    )
    payload = json.loads(raw, object_pairs_hook=unique)
    fields(payload, "rules")
    rules = payload["rules"]
    check(isinstance(rules, list) and len(rules) <= engine.MAX_RULES - 2)

    rows = []
    for index, rule in enumerate(rules, 1):
        fields(
            rule,
            "policy protocol srcPort srcCidr destPort destCidr",
            "comment syslogEnabled",
        )
        check(isinstance(rule.get("comment", ""), str), "commentaire invalide")
        action, protocol = rule["policy"], rule["protocol"]
        check(action in ("allow", "deny"), "action L3 inconnue")
        check(protocol in ("tcp", "udp", "any"), "protocole L3 hors modèle")
        check(
            isinstance(rule["srcPort"], str) and rule["srcPort"].lower() == "any",
            "port source contraint ou invalide",
        )
        log = rule.get("syslogEnabled", False)
        check(type(log) is bool, "indicateur syslog invalide")
        sources = _addresses(rule["srcCidr"])
        destinations = _addresses(rule["destCidr"])
        ports = _ports(rule["destPort"])
        check(protocol != "any" or ports == ("any",), "port avec protocole Any")

        count = len(ports) * sum(
            len(sources[family]) * len(destinations[family]) for family in WILDCARDS
        )
        check(count > 0, "aucune paire d’adresses de même famille")
        check(len(rows) + count <= engine.MAX_RULES - 2, "trop de règles Meraki")
        matches = (
            match
            for family in WILDCARDS
            for match in product(sources[family], destinations[family], ports)
        )
        for variant, (source, destination, port) in enumerate(matches, 1):
            rows.append(
                _row(
                    client.device,
                    f"l3-{index}-{variant}",
                    source,
                    destination,
                    protocol,
                    port,
                    action,
                    log,
                )
            )

    # L’API omet le défaut L3 sortant. Le moteur refuse sans règle correspondante.
    for family, (wildcard,) in WILDCARDS.items():
        rows.append(
            _row(
                client.device,
                f"l3-default-ipv{family}",
                wildcard,
                wildcard,
                "any",
                "any",
                "allow",
                False,
            )
        )
    return rows
