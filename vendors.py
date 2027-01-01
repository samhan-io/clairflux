# SPDX-License-Identifier: GPL-3.0-only
"""Lecture locale de sous-ensembles de politiques. Voir VENDORS.md."""

import json
import re
from ipaddress import IPv4Network

from defusedxml import ElementTree as ET

import engine


def check(ok, reason="structure ou critère non pris en charge"):
    if not ok:
        raise ValueError(reason)


def fields(obj, required, optional=""):
    """Refuser aussi les clés supplémentaires pour éviter les pertes de critères."""
    check(isinstance(obj, dict))
    keys = set(required.split())
    check(
        keys <= obj.keys() <= keys.union(optional.split()), "champs absents ou inconnus"
    )


def unique(pairs):
    result = {}
    for key, value in pairs:
        check(key not in result, "clé répétée")
        result[key] = value
    return result


def net(value):
    if value == "any":
        return value
    check(
        isinstance(value, str) and re.fullmatch(r"[0-9.]+(?:/[0-9]{1,2})?", value),
        "adresse IPv4 littérale attendue",
    )
    return str(IPv4Network(value, strict=True))


def rule(key, action, enabled, log, src="any", dst="any", service=("any", "any")):
    check(isinstance(key, str) and key == key.strip())
    return {
        "id": key,
        "action": action,
        "enabled": enabled,
        "log": log,
        "src": net(src),
        "dst": net(dst),
        "proto": service[0],
        "port": service[1],
        "owner": "",
    }


def forti_blocks(lines):
    """Ne lire que les sections explicites edit/next, sans interpréter de shell."""
    for line in lines:
        check(
            line
            in (
                "config firewall address",
                "config firewall service custom",
                "config firewall policy",
            ),
            "section FortiOS inconnue",
        )
        for entry in lines:
            if entry == "end":
                break
            match = re.fullmatch(r'edit (?:"([^"\\]+)"|([0-9]+))', entry)
            check(match, "edit attendu")
            values = {}
            for item in lines:
                if item == "next":
                    break
                token = re.fullmatch(
                    r'set ([a-z0-9-]+) (?:"([^"\\]+)"|([\w./-]+(?: [0-9.]+)?))', item
                )
                check(token and token[1] not in values, "set simple et unique attendu")
                values[token[1]] = token[2] or token[3]
            else:
                raise ValueError("next absent")
            yield line, match[1] or match[2], values
        else:
            raise ValueError("end absent")


def fortigate(text):
    addresses = {"all": "any"}
    services = {"ALL": ("any", "any")}
    lines = (s.strip() for s in text.split("\n") if s.strip())
    for section, key, obj in forti_blocks(lines):
        if section == "config firewall address":
            fields(obj, "subnet", "type uuid comment")
            check(obj.get("type", "ipmask") == "ipmask" and key not in addresses)
            ip, mask = obj["subnet"].split()
            network = IPv4Network((ip, mask), strict=True)
            check(str(network.netmask) == mask)
            addresses[key] = str(network)
        elif section == "config firewall service custom":
            proto = "tcp" if "tcp-portrange" in obj else "udp"
            field = proto + "-portrange"
            fields(obj, field, "protocol comment")
            check(
                key not in services
                and obj.get("protocol", "TCP/UDP/SCTP") == "TCP/UDP/SCTP"
            )
            check(re.fullmatch(r"[0-9]{1,5}(-[0-9]{1,5})?", obj[field]))
            services[key] = (proto, obj[field])
        else:
            fields(
                obj,
                "srcintf dstintf srcaddr dstaddr service schedule action status logtraffic",
                "name uuid comments nat",
            )
            check(re.fullmatch(r"[1-9][0-9]*", key))
            check(
                obj["srcintf"] == obj["dstintf"] == "any"
                and obj["schedule"] == "always"
                and obj.get("nat", "disable") == "disable",
                "interface, horaire ou NAT non représentable",
            )
            row = rule(
                key,
                {"accept": "allow", "deny": "deny"}[obj["action"]],
                {"enable": True, "disable": False}[obj["status"]],
                {"all": True, "disable": False}[obj["logtraffic"]],
                addresses[obj["srcaddr"]],
                addresses[obj["dstaddr"]],
                services[obj["service"]],
            )
            yield {**row, "origin": {"vendor": "FortiGate", "number": key}}


def panos(text):
    """XML limité au nœud rules. Exclure les déclarations DTD et les entités."""
    check(
        "xmlns" not in text and "<!" not in text and "<?" not in text,
        "déclaration XML interdite",
    )
    root = ET.fromstring(text, forbid_dtd=True)
    check(root.tag == "rules" and not root.attrib)
    for node in root.iter():
        check(
            not (node.tail or "").strip()
            and (not len(node) or not (node.text or "").strip())
        )
    for entry in root:
        check(entry.tag == "entry")
        fields(entry.attrib, "name", "uuid")
        data = unique((child.tag, child) for child in entry)
        members = [
            "from",
            "to",
            "source",
            "destination",
            "source-user",
            "application",
            "service",
            "category",
        ]
        fields(
            data,
            " ".join(members) + " action disabled log-start log-end",
            "negate-source negate-destination rule-type description",
        )
        values = {}
        for tag, elem in data.items():
            check(not elem.attrib)
            if tag in members:
                check(len(elem) == 1 and elem[0].tag == "member" and not elem[0].attrib)
                elem = elem[0]
                if tag not in ("source", "destination"):
                    check(elem.text == "any", "membre PAN-OS non représentable")
            check(not len(elem))
            values[tag] = elem.text
        check(values.get("rule-type", "universal") == "universal")
        for tag in ("negate-source", "negate-destination"):
            check(values.get(tag, "no") == "no")
        flags = {"yes": True, "no": False}
        start, end = flags[values["log-start"]], flags[values["log-end"]]
        row = rule(
            entry.attrib["name"],
            {"allow": "allow", "deny": "deny", "drop": "deny"}[values["action"]],
            not flags[values["disabled"]],
            start or end,
            values["source"],
            values["destination"],
        )

        yield {
            **row,
            "origin": {
                "vendor": "PAN-OS",
                "ref": entry.attrib.get("uuid") or entry.attrib["name"],
            },
        }


def cp_object(obj, kind):
    fields(obj, "type name", "uid domain")
    check(obj["type"] == kind)
    return obj["name"]


def cp_member(items):
    check(isinstance(items, list) and len(items) == 1 and isinstance(items[0], dict))
    item = items[0]
    if item.get("type") == "host":
        fields(item, "type name ipv4-address", "uid domain")
        check(re.fullmatch(r"[0-9.]+", item["ipv4-address"]))
        return net(item["ipv4-address"])
    check(cp_object(item, "CpmiAnyObject") == "Any")
    return "any"


def _cp_dictionary(doc):
    """Résoudre une seule page IPv4, sans mélanger objets intégrés et UID."""
    # Import tardif : les connecteurs utilisent les validateurs du présent module.
    # _convert ne contacte jamais le gestionnaire et borne les groupes imbriqués.
    from connectors.checkpoint import _convert, _rules, _uid

    fields(doc, "from to total rulebase objects-dictionary", "uid name")
    check(all(type(doc[k]) is int for k in ("from", "to", "total")))
    check(doc["from"] == 1 and 0 < doc["to"] == doc["total"] <= engine.MAX_RULES)
    check(isinstance(doc["objects-dictionary"], list))
    objects = {}
    for obj in doc["objects-dictionary"]:
        check(isinstance(obj, dict))
        uid = _uid(obj["uid"])
        check(uid not in objects)
        kind = obj["type"]
        required = {
            "host": "ipv4-address",
            "network": "subnet4 mask-length4",
            "address-range": "ipv4-address-first ipv4-address-last",
            "group": "members",
            "service-group": "members",
            "service-tcp": "port",
            "service-udp": "port",
            "RulebaseAction": "name",
            "Track": "name",
            "Global": "name",
            "CpmiAnyObject": "name",
        }[kind]
        optional = "name domain comments meta-info"
        if kind in ("service-tcp", "service-udp"):
            optional += " source-port match-by-protocol-signature protocol"
        fields(obj, f"uid type {required}", optional)
        if "members" in obj:
            check(isinstance(obj["members"], list) and obj["members"])
            for member in obj["members"]:
                _uid(member)
        objects[uid] = obj

    check(isinstance(doc["rulebase"], list))
    for entry in doc["rulebase"]:
        check(isinstance(entry, dict))
        if entry["type"] == "access-section":
            fields(entry, "type rulebase", "uid name comments meta-info")
    rules = list(_rules(doc["rulebase"]))
    check(len(rules) == doc["total"])
    seen = set()
    remaining = engine.MAX_RULES
    for number, item in enumerate(rules, 1):
        uid = _uid(item["uid"])
        check(uid not in seen and uid not in objects)
        seen.add(uid)
        check(type(item["rule-number"]) is int and item["rule-number"] == number)
        fields(
            item["track"],
            "type",
            "per-session per-connection accounting enable-firewall-session",
        )
        for key in ("source", "destination", "service"):
            check(isinstance(item[key], list))
            for ref in item[key]:
                _uid(ref)
        # parse ajoute l'équipement fourni par l'opérateur à toutes les variantes.
        for row in _convert(item, objects, "ipv4", "", remaining):
            remaining -= 1
            yield row


def checkpoint(text):
    """Une couche complète, objets intégrés ou dictionnaire, sans accès réseau."""
    doc = json.loads(text, object_pairs_hook=unique)
    if isinstance(doc, dict) and "objects-dictionary" in doc:
        yield from _cp_dictionary(doc)
        return
    fields(doc, "from to total rulebase", "uid name")
    rows = doc["rulebase"]
    check(
        isinstance(rows, list)
        and all(type(doc[k]) is int for k in ("from", "to", "total"))
    )
    check(
        doc["from"] == 1 and doc["to"] == doc["total"] == len(rows),
        "pagination incomplète",
    )
    for pos, item in enumerate(rows, 1):
        fields(
            item,
            "type uid rule-number source destination service source-negate destination-negate "
            "service-negate action enabled track time vpn install-on",
            "name comments domain meta-info content content-negate content-direction",
        )
        check(
            item["type"] == "access-rule"
            and type(item["rule-number"]) is int
            and item["rule-number"] == pos
        )
        check(
            all(
                item.get(k + "-negate", False) is False
                for k in ("source", "destination", "service", "content")
            )
        )
        for key in ("time", "vpn", "service", "content"):
            if key in item:
                check(cp_member(item[key]) == "any")
        check(item.get("content-direction", "any") == "any")
        targets = item["install-on"]
        check(
            isinstance(targets, list)
            and len(targets) == 1
            and cp_object(targets[0], "Global") == "Policy Targets"
        )
        fields(
            item["track"],
            "type",
            "per-session per-connection accounting enable-firewall-session",
        )
        track = cp_object(item["track"]["type"], "Track")
        row = rule(
            item["uid"],
            {"Accept": "allow", "Drop": "deny"}[
                cp_object(item["action"], "RulebaseAction")
            ],
            item["enabled"],
            {"Log": True, "None": False}[track],
            cp_member(item["source"]),
            cp_member(item["destination"]),
        )

        yield {
            **row,
            "origin": {
                "vendor": "Check Point",
                "number": str(item["rule-number"]),
                "ref": item["uid"],
            },
        }


def stormshield(text):
    """Lire les instructions d'ajout en fin de liste sans jamais les exécuter."""
    policy = None
    position = 0
    for line in text.split("\n"):
        if not line.strip():
            continue
        parts = line.split()
        check(parts[:4] == ["CONFIG", "FILTER", "RULE", "INSERT"])
        obj = unique(part.split("=", 1) for part in parts[4:])
        fields(
            obj,
            "index type state action srctarget dsttarget loglevel ipproto",
            "global srcport dstport schedule",
        )
        check(re.fullmatch(r"[1-9][0-9]*", obj["index"]))
        policy = policy or obj["index"]
        check(
            policy == obj["index"]
            and obj["type"] == "filter"
            and obj.get("global", "0") == "0"
        )
        check(
            obj["srctarget"]
            == obj["dsttarget"]
            == obj.get("srcport", "any")
            == obj.get("dstport", "any")
            == "any"
            and obj.get("schedule", "anytime") == "anytime"
        )
        position += 1
        yield rule(
            f"{policy}-{position}",
            {"pass": "allow", "block": "deny"}[obj["action"]],
            {"on": True, "off": False}[obj["state"]],
            {"none": False, "log": True}[obj["loglevel"]],
            service=({"TCP": "tcp", "UDP": "udp", "any": "any"}[obj["ipproto"]], "any"),
        )


PARSERS = {
    "fortigate": fortigate,
    "panos": panos,
    "checkpoint": checkpoint,
    "stormshield": stormshield,
}


def parse(kind, text, device):
    """Tout ou rien. Aucun extrait potentiellement sensible dans les erreurs."""
    check(isinstance(kind, str) and kind in PARSERS, "format inconnu")
    check(
        isinstance(text, str) and 0 < len(text) <= 2_000_000,
        "taille de fichier invalide",
    )
    check(
        isinstance(device, str) and device.strip() == device and device,
        "équipement requis",
    )
    rows = []
    try:
        for row in PARSERS[kind](text.removeprefix("\ufeff")):
            check(len(rows) < engine.MAX_RULES)
            rows.append(dict(row, device=device))
        check(rows)
        return engine.normalize(rows)
    except (
        ET.ParseError,
        KeyError,
        TypeError,
        ValueError,
        RecursionError,
        OverflowError,
    ):
        raise ValueError(
            f"{kind} : extrait invalide ou non représentable ({len(rows)} règles lues, import annulé). Voir VENDORS.md."
        ) from None
