# SPDX-License-Identifier: GPL-3.0-only
"""Lecture d'une couche Check Point Management, dans une seule famille IP."""

import json
from hashlib import sha256
from ipaddress import IPv4Address, IPv6Address, ip_network, summarize_address_range
from itertools import product

import engine
from vendors import check, fields, unique


def _post(client, command, payload, sid=None):
    """Les URL de la réponse ne sont jamais suivies."""
    headers = {"Content-Type": "application/json"}
    if sid:
        headers["X-chkp-sid"] = sid
    raw = client.request(
        "POST",
        "/web_api/" + command,
        headers=headers,
        body=json.dumps(payload).encode(),
    )
    data = json.loads(raw, object_pairs_hook=unique)
    check(isinstance(data, dict) and "code" not in data)
    return data


def _uid(value):
    check(
        isinstance(value, str)
        and value
        and len(value) <= 160
        and value.isprintable()
        and value.strip() == value
    )
    return value


def _rules(entries, sections=True):
    """Les sections sont des titres, les couches imbriquées changent la décision."""
    check(isinstance(entries, list))
    for entry in entries:
        if sections and entry["type"] == "access-section":
            yield from _rules(entry["rulebase"], False)
        else:
            check(entry["type"] == "access-rule")
            yield entry


def _addresses(obj, family):
    addr = IPv4Address if family == "ipv4" else IPv6Address

    def parse(value):
        check(isinstance(value, str) and "%" not in value)
        return addr(value)

    if obj["type"] == "host":
        yield str(parse(obj[family + "-address"]))
    elif obj["type"] == "network":
        prefix = obj["mask-length4" if family == "ipv4" else "mask-length6"]
        check(type(prefix) is int)
        yield str(
            ip_network(
                (parse(obj["subnet4" if family == "ipv4" else "subnet6"]), prefix)
            )
        )
    else:
        check(obj["type"] == "address-range")
        for network in summarize_address_range(
            parse(obj[family + "-address-first"]), parse(obj[family + "-address-last"])
        ):
            yield str(network)


def _service(obj):
    check(obj.get("source-port", "") in ("", "0-65535"))
    check(obj.get("match-by-protocol-signature", False) is False)
    check(obj.get("protocol", "") in ("", "None", "none"))
    check(isinstance(obj["port"], str) and engine.PORT_PATTERN.fullmatch(obj["port"]))
    return {"service-tcp": "tcp", "service-udp": "udp"}[obj["type"]], obj["port"]


def _any(obj):
    return obj["type"] == "CpmiAnyObject" and obj["name"] == "Any"


def _expand(refs, objects, family, services=False):
    """Borner le travail même si des groupes se référencent mutuellement."""
    values = []
    remaining = 4000

    def visit(items, depth):
        nonlocal remaining
        check(depth <= 16 and isinstance(items, list) and items)
        for ref in items:
            remaining -= 1
            check(remaining >= 0)
            obj = objects[_uid(ref["uid"] if isinstance(ref, dict) else ref)]
            if obj["type"] == ("service-group" if services else "group"):
                visit(obj["members"], depth + 1)
            elif _any(obj):
                values.append(
                    ("any", "any")
                    if services
                    else ("any6" if family == "ipv6" else "any")
                )
            elif services:
                values.append(_service(obj))
            else:
                values.extend(_addresses(obj, family))
            check(len(values) <= engine.MAX_RULES)

    visit(refs, 0)
    return list(dict.fromkeys(values))


def _convert(rule, objects, family, device, budget):
    fields(
        rule,
        "type uid rule-number source destination service source-negate destination-negate "
        "service-negate action enabled track time vpn install-on",
        "name comments domain meta-info content content-negate content-direction custom-fields action-settings",
    )
    check(
        all(
            rule.get(k + "-negate", False) is False
            for k in ("source", "destination", "service", "content")
        )
    )
    check(
        rule.get("action-settings", {}) == {}
        and rule.get("content-direction", "any") == "any"
    )
    for key in ("time", "vpn", "content"):
        if key in rule:
            refs = rule[key]
            check(isinstance(refs, list) and len(refs) == 1 and _any(objects[refs[0]]))
    targets = rule["install-on"]
    check(isinstance(targets, list) and len(targets) == 1)
    target = objects[targets[0]]
    check(target["type"] == "Global" and target["name"] == "Policy Targets")
    action = objects[rule["action"]]
    track = objects[rule["track"]["type"]]
    check(action["type"] == "RulebaseAction" and track["type"] == "Track")
    sources = _expand(rule["source"], objects, family)
    destinations = _expand(rule["destination"], objects, family)
    services = _expand(rule["service"], objects, family, True)
    count = len(sources) * len(destinations) * len(services)
    check(0 < count <= budget)
    # Toutes les variantes gardent le numéro dans la couche et l'UID d'origine.
    origin = {
        "vendor": "Check Point",
        "number": str(rule["rule-number"]),
        "ref": rule["uid"],
    }
    for i, (src, dst, (proto, port)) in enumerate(
        product(sources, destinations, services), 1
    ):
        yield {
            "device": device,
            "id": rule["uid"] + (f"#{i}" if count > 1 else ""),
            "origin": origin,
            "src": src,
            "dst": dst,
            "proto": proto,
            "port": port,
            "action": {"Accept": "allow", "Drop": "deny", "Reject": "deny"}[
                action["name"]
            ],
            "enabled": rule["enabled"],
            "log": {
                "Log": True,
                "None": False,
                "Detailed Log": True,
                "Extended Log": True,
            }[track["name"]],
            "owner": "",
        }


def _read(client, sid, layer, size, family):
    """Chaque page doit couvrir exactement la suite des numéros attendus."""
    rows = []
    seen = set()
    fingerprints = {}
    identity = None
    offset = 0
    while True:
        page = _post(
            client,
            "show-access-rulebase",
            {
                "name": layer,
                "limit": size,
                "offset": offset,
                "details-level": "full",
                "use-object-dictionary": True,
            },
            sid,
        )
        start, end, total = (page[k] for k in ("from", "to", "total"))
        check(all(type(n) is int for n in (start, end, total)))
        check(
            start == offset + 1
            and start <= end <= total <= engine.MAX_RULES
            and end - offset <= size
        )
        current = (_uid(page["uid"]), total)
        check(identity in (None, current) and page.get("name", layer) == layer)
        identity = current
        objects = {}
        for obj in page["objects-dictionary"]:
            key = _uid(obj["uid"])
            check(key not in objects)
            # Un même UID doit conserver sa définition entre les pages.
            digest = sha256(json.dumps(obj, sort_keys=True).encode()).digest()
            check(fingerprints.setdefault(key, digest) == digest)
            objects[key] = obj
        for rule in _rules(page["rulebase"]):
            offset += 1
            check(
                type(rule["rule-number"]) is int
                and rule["rule-number"] == offset <= end
            )
            uid = _uid(rule["uid"])
            check(uid not in seen)
            seen.add(uid)
            rows.extend(
                _convert(
                    rule, objects, family, client.device, engine.MAX_RULES - len(rows)
                )
            )
        check(offset == end)
        if end == total:
            return engine.normalize(rows)


def fetch(client, options):
    """Ouvrir une session de lecture et tenter sa fermeture même après un rejet."""
    fields(options, "layer", "domain page_size family")
    layer = _uid(options["layer"])
    size = options.get("page_size", 50)
    family = options.get("family", "ipv4")
    check(type(size) is int and 1 <= size <= 100 and family in ("ipv4", "ipv6"))
    check(isinstance(client.secret, str) and client.secret)
    payload = {"api-key": client.secret, "read-only": True}
    if "domain" in options:
        payload["domain"] = _uid(options["domain"])
    try:
        sid = _post(client, "login", payload)["sid"]
        check(
            isinstance(sid, str)
            and 0 < len(sid) <= 4096
            and sid.isascii()
            and sid.isprintable()
            and " " not in sid
        )
        try:
            return _read(client, sid, layer, size, family)
        finally:
            _post(client, "logout", {}, sid)
    except (
        ValueError,
        TypeError,
        KeyError,
        OverflowError,
        RecursionError,
        AttributeError,
    ):
        raise ValueError(
            "Check Point : session, pagination ou règle non représentable. Collecte annulée."
        ) from None
