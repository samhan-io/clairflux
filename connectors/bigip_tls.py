# SPDX-License-Identifier: GPL-3.0-only
"""Lire les profils SSL attachés et les métadonnées publiques de certificat."""

import re
from datetime import UTC, datetime

from connectors.bigip import _check_virtual_rules, _get, _items, _name
from vendors import check


def _leg(enabled=None):
    return {
        "enabled": enabled,
        "profile": "",
        "cert": "",
        "expires_at": "",
        "validation": "unknown",
        "sni": "",
    }


def _dns_name(name):
    """Limiter le rapprochement générique aux étiquettes DNS ASCII simples."""
    return 0 < len(name) <= 253 and all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in name.split(".")
    )


def _select(rows, sni):
    """Rapprochement local sans présumer de la priorité des profils TMOS."""
    names = [p.get("serverName") for p in rows]
    if len(rows) == 1 and "*" not in str(names[0]):
        return rows[0]
    sni = sni.lower()
    matches = []
    wildcard = False
    for profile, name in zip(rows, names):
        if not isinstance(name, str):
            return None
        name = name.lower()
        if "*" in name:
            wildcard = True
            if not (name.startswith("*.") and _dns_name(name[2:]) and _dns_name(sni)):
                return None
            # Une seule étiquette. Ne pas départager un motif et un nom exact.
            if sni.partition(".")[2] == name[2:]:
                matches.append(profile)
        elif sni and name == sni:
            matches.append(profile)
    if len(matches) == 1:
        return matches[0]
    if matches or wildcard:
        return None
    defaults = [
        p for p in rows if p.get("sniDefault") is True and p.get("sniRequire") is False
    ]
    return defaults[0] if len(defaults) == 1 else None


def _certificate(client, profile):
    # Une chaîne héritée ou un indicateur non reconnu ne suffit pas à
    # identifier le certificat effectif du profil parent.
    inherited = profile.get("inheritCertkeychain")
    if "inheritCertkeychain" in profile and not (
        inherited is False
        or (isinstance(inherited, str) and inherited.lower() == "false")
    ):
        return "", ""
    chains = profile.get("certKeyChain", [])
    check(isinstance(chains, list))
    certs = {c.get("cert") for c in chains} if chains else {profile.get("cert")}
    if len(certs) != 1 or not next(iter(certs)):
        return "", ""
    name = next(iter(certs))
    row = _get(
        client, "sys/file/ssl-cert/" + _name(name) + "?$select=fullPath,expirationDate"
    )
    check(row.get("fullPath") == name)
    value = row.get("expirationDate")
    if not value:
        return name, ""
    check(str(value).isdigit() and 0 < int(value) < 253402300800)
    return name, datetime.fromtimestamp(int(value), UTC).isoformat()


def fetch(client, virtual, sni):
    base = "ltm/virtual/" + _name(virtual)
    vs = _get(
        client,
        base + "?$select=fullPath,enabled,disabled,rules,policies,destination,pool",
    )
    check(
        vs.get("fullPath") == virtual
        and vs.get("enabled") is True
        and not vs.get("disabled")
    )
    check(not vs.get("policies"), "Sélection dynamique du profil non déterministe.")
    _check_virtual_rules(client, vs)
    attached = _items(client, base + "/profiles?$select=fullPath,context")
    check(len(attached) <= 128)
    result = {}
    for side, context, fields in (
        (
            "client",
            "clientside",
            "cert,certKeyChain,inheritCertkeychain,serverName,sniDefault,sniRequire",
        ),
        ("server", "serverside", "peerCertMode,expireCertResponseControl,serverName"),
    ):
        paths = {
            p["fullPath"] for p in attached if p.get("context") in (context, "all")
        }
        profiles = _items(
            client, "ltm/profile/" + side + "-ssl?$select=fullPath," + fields
        )
        rows = [p for p in profiles if p["fullPath"] in paths]
        if not rows:
            result[side] = _leg(False if not paths else None)
            continue
        p = (
            _select(rows, sni)
            if side == "client"
            else rows[0]
            if len(rows) == 1
            else None
        )
        leg = _leg(True)
        if p:
            leg["profile"] = p["fullPath"]
            if side == "client":
                leg["sni"] = sni
                leg["cert"], leg["expires_at"] = _certificate(client, p)
            else:
                leg["sni"] = p.get("serverName") or ""
                if (
                    p.get("peerCertMode") == "ignore"
                    or p.get("expireCertResponseControl") == "ignore"
                ):
                    leg["validation"] = "ignore"
                elif (
                    p.get("peerCertMode") == "require"
                    and p.get("expireCertResponseControl") == "drop"
                ):
                    leg["validation"] = "strict"
        result[side] = leg
    return result, vs
