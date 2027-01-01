# SPDX-License-Identifier: GPL-3.0-only
"""Lecture HTTPS SERVERD du slot local actif. Voir docs/api-stormshield.md."""

import re
import shlex
from base64 import b64encode
from contextlib import contextmanager
from ipaddress import ip_network
from urllib.parse import quote, urlencode

from defusedxml import ElementTree as ET

import engine
from vendors import check, fields, unique


def _xml(raw):
    return ET.fromstring(raw, forbid_dtd=True)


def _post(client, path, values):
    return _xml(
        client.request(
            "POST",
            path,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=urlencode(values).encode("ascii"),
        )
    )


def _query(client, sid, command, expected):
    """Exiger les deux marqueurs SERVERD de début et fin avant décodage."""
    root = _xml(
        client.request(
            "GET", "/api/command?sessionid=" + sid + "&cmd=" + quote(command, safe="")
        )
    )
    check(root.get("code") == "100" and len(root) == 2)
    begin, end = root
    check(
        begin.get("ret") == "101"
        and end.get("ret") == "100"
        and len(begin) == 1
        and not len(end)
    )
    data = begin[0]
    check(data.get("format") == expected)
    return unique((section.attrib["title"].lower(), section) for section in data)


@contextmanager
def _session(client):
    """Ouvrir une session SERVERD et la fermer même si le décodage échoue."""
    check(client.username and client.secret, "SNS exige un compte de lecture.")
    auth = _post(
        client,
        "/auth/admin.html",
        {
            "uid": b64encode(client.username.encode()),
            "pswd": b64encode(client.secret.encode()),
            "app": "sslclient",
        },
    )
    check(auth.get("msg") == "AUTH_SUCCESS")
    login = _post(client, "/api/auth/login", {"app": "sslclient", "id": 0})
    session_id = login.findtext("sessionid")
    check(login.get("code") == "100" and session_id)
    sid = quote(session_id, safe="")
    try:
        yield sid
    finally:
        client.request("GET", "/api/auth/logout?sessionid=" + sid)


def _slot(client, sid):
    sections = _query(client, sid, "CONFIG SLOT LIST type=filter global=0", "section")
    status = unique(
        (key.attrib["name"].lower(), key.attrib["value"]) for key in sections["global"]
    )
    number = status["active"]
    check(
        re.fullmatch(r"[0-9]{1,2}", number)
        and int(number) > 0
        and status.get("sync") == "1"
    )
    return int(number)


def _resolve(token, mapping):
    """Aucune expansion implicite des objets, négations ou groupes."""
    check(token and not any(c in token for c in "!,|"))
    if token.lower() == "any":
        return "any"
    return mapping.get(token, token)


def _rule(device, slot, position, line, options):
    # Une réponse SERVERD normalisée représente les règles comme des lignes
    # texte. Ne pas accepter un élément différent ayant fortuitement le même
    # contenu, ni des attributs ajoutés par une variante inconnue.
    check(line.tag == "line" and not line.attrib and not len(line))
    check(line.text and line.text.isprintable())
    tokens = shlex.split(line.text)
    check(all("=" in t for t in tokens))
    row = unique((key.lower(), val) for key, val in (t.split("=", 1) for t in tokens))
    defaults = {
        "srcport": "any",
        "srcif": "any",
        "dstif": "any",
        "schedule": "anytime",
        "srcportop": "eq",
        "dstportop": "eq",
        "via": "any",
        "inspection": "firewall",
        "type": "filter",
        "global": "0",
    }
    fields(
        row,
        "state action srctarget dsttarget ipproto loglevel",
        "comment rulename dstport " + " ".join(defaults),
    )
    check(all(row.get(k, v).lower() == v for k, v in defaults.items()))
    addresses = []
    for field in ("srctarget", "dsttarget"):
        address = _resolve(row[field], options.get("networks", {}))
        if address == "any":
            check(row[field].lower() == "any")
        else:
            check("%" not in address)
            address = str(ip_network(address, strict=True))
        addresses.append(address)
    if addresses == ["any", "any"] and options.get("family") == "ipv6":
        addresses = ["any6", "any6"]
    port = _resolve(row.get("dstport", "any"), options.get("services", {}))
    check(port != "any" or row.get("dstport", "any").lower() == "any")
    proto = row["ipproto"].lower()
    check(proto != "any" or port == "any")
    origin = {"vendor": "Stormshield"}
    if row.get("rulename"):
        origin["ref"] = row["rulename"]
    return {
        "device": device,
        "id": f"{slot}-{position}",
        "src": addresses[0],
        "dst": addresses[1],
        "proto": proto,
        "port": port,
        "action": {"pass": "allow", "block": "deny"}[row["action"]],
        "enabled": {"on": True, "off": False}[row["state"]],
        "log": {"none": False, "log": True, "minor": True, "major": True}[
            row["loglevel"]
        ],
        "owner": "",
        "origin": origin,
    }


def fetch(client, options):
    """Les deux authentifications partagent les cookies du transport HTTPS."""
    fields(options, "", "networks services family")
    check(options.get("family", "ipv4") in ("ipv4", "ipv6"))
    for name in ("networks", "services"):
        mapping = options.get(name, {})
        check(
            isinstance(mapping, dict)
            and all(
                isinstance(v, str) and v and v == v.strip() for v in mapping.values()
            )
        )
    try:
        with _session(client) as sid:
            slot = _slot(client, sid)
            sections = _query(
                client,
                sid,
                f"CONFIG FILTER EXPLICIT index={slot} type=filter output=plain global=0 useclone=0",
                "list",
            )
            check(
                set(sections) == {"filter"}
                and 0 < len(sections["filter"]) <= engine.MAX_RULES
            )
            result = engine.normalize(
                [
                    _rule(client.device, slot, i, line, options)
                    for i, line in enumerate(sections["filter"], 1)
                ]
            )
            check(slot == _slot(client, sid))
            return result
    except ValueError, KeyError, TypeError, ET.ParseError, AttributeError:
        raise ValueError(
            "SNS : session refusée, slot non synchronisé ou règle non représentable. Collecte annulée."
        ) from None
