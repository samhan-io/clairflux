# SPDX-License-Identifier: GPL-3.0-only
"""Projection en lecture seule d'un seul sens d'un groupe de sécurité EC2."""

import re
from contextlib import closing
from ipaddress import ip_network

import engine
from vendors import check, fields

DIRECTIONS = {"ingress": "IpPermissions", "egress": "IpPermissionsEgress"}
REMOTE_RANGES = (("IpRanges", "CidrIp", 4), ("Ipv6Ranges", "CidrIpv6", 6))


def _describe(region, group_id):
    """Utiliser la chaîne d'identification AWS et un seul appel EC2 régional."""
    try:
        import boto3
        from botocore.config import Config
    except ImportError:
        raise ValueError("Le connecteur AWS exige une installation de boto3.") from None

    try:
        config = Config(
            connect_timeout=5,
            read_timeout=15,
            retries={"total_max_attempts": 1},
            ignore_configured_endpoint_urls=True,
        )
        with closing(boto3.client("ec2", region_name=region, config=config)) as ec2:
            return ec2.describe_security_groups(GroupIds=[group_id])
    except Exception:  # noqa: BLE001 - les erreurs de fournisseurs externes peuvent contenir des secrets
        # Le SDK et ses fournisseurs d'identifiants peuvent inclure des données
        # d'authentification ou de configuration dans leurs exceptions.
        raise ValueError("Échec de la lecture du groupe de sécurité AWS.") from None


def _cidr(value):
    check(isinstance(value, str) and "%" not in value, "CIDR littéral attendu.")
    _, separator, prefix = value.partition("/")
    check(
        separator and engine.PREFIX_PATTERN.fullmatch(prefix), "CIDR littéral attendu."
    )
    return ip_network(value)


def _list(value):
    check(
        isinstance(value, list) and len(value) <= engine.MAX_RULES,
        "Liste AWS invalide ou trop volumineuse.",
    )
    return value


def _service(permission):
    proto = permission["IpProtocol"]
    if proto == "-1":
        # AWS applique ce protocole à tous les ports, même si des bornes existent.
        return "any", "any"
    check(proto in ("tcp", "udp"), "Protocole AWS hors du modèle ClairFlux.")
    first, last = permission.get("FromPort"), permission.get("ToPort")
    check(
        type(first) is int and type(last) is int and 1 <= first <= last <= 65535,
        "Plage de ports AWS hors du modèle ClairFlux.",
    )
    return proto, str(first) if first == last else f"{first}-{last}"


def _remotes(permission):
    fields(
        permission,
        "IpProtocol",
        "FromPort ToPort IpRanges Ipv6Ranges UserIdGroupPairs PrefixListIds",
    )
    check(
        not _list(permission.get("UserIdGroupPairs", []))
        and not _list(permission.get("PrefixListIds", [])),
        "Référence de groupe ou de liste de préfixes AWS non représentable.",
    )
    remotes = []
    for ranges, key, version in REMOTE_RANGES:
        for item in _list(permission.get(ranges, [])):
            fields(item, key, "Description")
            cidr = _cidr(item[key])
            check(cidr.version == version, "Famille AWS incohérente.")
            remotes.append(cidr)
    check(remotes and len(remotes) <= engine.MAX_RULES, "CIDR distants AWS invalides.")
    return remotes


def fetch(client, options):
    """Lire le groupe configuré. Le contexte ClairFlux fournit uniquement device."""
    fields(options, "region group_id direction local_cidrs")
    region, group_id, direction = (
        options["region"],
        options["group_id"],
        options["direction"],
    )
    check(
        isinstance(region, str)
        and re.fullmatch(r"[a-z]{2,4}(?:-[a-z0-9]{1,12}){1,4}-[1-9][0-9]?", region),
        "Région AWS invalide.",
    )
    check(
        isinstance(group_id, str)
        and re.fullmatch(r"sg-(?:[0-9a-f]{8}|[0-9a-f]{17})", group_id),
        "Identifiant de groupe de sécurité AWS invalide.",
    )
    check(direction in ("ingress", "egress"), "Sens AWS invalide.")
    cidrs = [_cidr(value) for value in _list(options["local_cidrs"])]
    check(cidrs and len(set(cidrs)) == len(cidrs), "CIDR locaux absents ou répétés.")
    local_by_family = {
        version: [cidr for cidr in cidrs if cidr.version == version]
        for version in (4, 6)
    }

    response = _describe(region, group_id)
    check(
        isinstance(response, dict) and not response.get("NextToken"),
        "Réponse AWS incomplète.",
    )
    groups = _list(response.get("SecurityGroups"))
    check(
        len(groups) == 1
        and isinstance(groups[0], dict)
        and groups[0].get("GroupId") == group_id,
        "Réponse AWS incohérente pour le groupe demandé.",
    )
    permissions = _list(groups[0].get(DIRECTIONS[direction]))
    rows = []
    remote_count = 0
    for permission in permissions:
        remotes = _remotes(permission)
        proto, port = _service(permission)
        remote_count += len(remotes)
        check(remote_count <= engine.MAX_RULES, "Trop de CIDR distants AWS.")
        for remote in remotes:
            for local in local_by_family[remote.version]:
                check(len(rows) < engine.MAX_RULES, "Trop de règles AWS projetées.")
                src, dst = (
                    (remote, local) if direction == "ingress" else (local, remote)
                )
                rows.append(
                    {
                        "device": client.device,
                        "id": f"{group_id}/{direction}/{src}/{dst}/{proto}/{port}",
                        "src": str(src),
                        "dst": str(dst),
                        "proto": proto,
                        "port": port,
                        "action": "allow",
                        "enabled": True,
                        "log": False,
                        "owner": "",
                    }
                )
    check(rows, "Aucune règle AWS représentable dans le périmètre choisi.")
    return engine.normalize(sorted(rows, key=lambda row: row["id"]))
