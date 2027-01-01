# SPDX-License-Identifier: GPL-3.0-only
"""Lectures ponctuelles du registre, sans écriture sur les équipements."""

import json
from urllib.parse import urlencode

import connectors
from connectors import bigip, fortigate, panos, stormshield
from vendors import check, fields, unique

KINDS = ("bigip", "fortigate", "panos", "stormshield")


def _bigip(client, options):
    """Limiter le test à une ressource. Ne suivre aucun lien de pagination."""
    fields(options, "", "virtuals gateways chassis route_domain domains")
    names = options.get("virtuals", [])
    check(isinstance(names, list) and len(names) <= 128, "Liste de VIP invalide.")
    for name in names:
        bigip._name(name)
    if "route_domain" in options:
        number = bigip._domain_id(options["route_domain"])
        domains = bigip._items(client, "net/route-domain")
        check(
            any(
                isinstance(row, dict)
                and type(row.get("id")) is int
                and row["id"] == number
                for row in domains
            ),
            "BIG-IP : Route Domain demandé introuvable.",
        )
        return
    if names:
        row = bigip._get(client, "ltm/virtual/" + bigip._name(names[0]))
        check(row.get("fullPath") == names[0], "BIG-IP : VIP demandée introuvable.")
        return
    # Une fiche neuve peut être testée avant de choisir les VIP à importer.
    raw = client.request(
        "GET",
        "/mgmt/tm/ltm/virtual?$top=1&$select=fullPath",
        headers={"X-F5-Auth-Token": client.secret},
    )
    result = json.loads(raw, object_pairs_hook=unique)
    check(
        isinstance(result, dict)
        and "code" not in result
        and isinstance(result.get("items"), list)
        and len(result["items"]) <= 1
        and all(
            isinstance(item, dict)
            and isinstance(item.get("fullPath"), str)
            and item["fullPath"].startswith("/")
            for item in result["items"]
        ),
        "BIG-IP : réponse iControl REST invalide.",
    )


def _fortigate(client, options):
    vdom, _ = fortigate._options(options)
    api = fortigate._Cmdb(client, vdom)
    query = urlencode({"vdom": vdom, "start": 0, "count": 1})
    raw = client.request(
        "GET", "/api/v2/cmdb/firewall/policy?" + query, headers=api.headers
    )
    result = json.loads(raw, object_pairs_hook=unique)
    check(
        isinstance(result, dict)
        and result.get("status") == "success"
        and result.get("http_status") == 200
        and result.get("http_method", "GET") == "GET"
        and isinstance(result.get("results"), list)
        and len(result["results"]) <= 1
        and all(
            isinstance(item, dict)
            and type(item.get("policyid")) is int
            and item["policyid"] > 0
            for item in result["results"]
        ),
        "FortiGate : réponse CMDB invalide.",
    )
    check(result.get("vdom") == vdom, "FortiGate : VDOM demandé absent.")


def _panos(client, options):
    local = options.copy()
    serial = local.pop("target", None)
    if "target" in options and not serial:
        raise ValueError("Numéro de série Panorama invalide.")
    vsys, _ = panos._options(local)
    path = f"/config/devices/entry/vsys/entry[@name='{vsys}']"
    result = panos._show(client, path, serial)
    check(
        len(result) == 1 and result[0].tag == "entry" and result[0].get("name") == vsys,
        "PAN-OS : système virtuel demandé introuvable.",
    )


def _stormshield(client, options):
    fields(options, "", "networks services family")
    check(options.get("family", "ipv4") in ("ipv4", "ipv6"), "SNS : famille invalide.")
    # La session est fermée même si le slot est incohérent.
    stage = "authentification SERVERD refusée"
    try:
        with stormshield._session(client) as sid:
            stage = "slot actif illisible ou non synchronisé"
            stormshield._slot(client, sid)
            stage = "fermeture de session impossible"
    except (ValueError, KeyError, TypeError, stormshield.ET.ParseError) as exc:
        if isinstance(exc, ValueError) and str(exc).startswith(
            "Réponse HTTPS non acceptée ("
        ):
            raise
        raise ValueError("SNS : " + stage + ".") from None


def probe(client, kind, options):
    """Vérifier l'accès en lecture sans construire ni enregistrer de proposition."""
    check(
        kind in KINDS and isinstance(options, dict), "Connecteur ou options invalides."
    )
    probes = {
        "bigip": _bigip,
        "fortigate": _fortigate,
        "panos": _panos,
        "stormshield": _stormshield,
    }
    probes[kind](client, options)


def fetch(client, kind, options):
    """Renvoyer le changement LTM ou les règles normalisées des collecteurs existants."""
    check(
        kind in KINDS and isinstance(options, dict), "Connecteur ou options invalides."
    )
    if kind == "bigip":
        return bigip.fetch(client, options)
    return connectors.fetch(kind, client, options)
