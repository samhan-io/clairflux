# SPDX-License-Identifier: GPL-3.0-only
"""Lecture de la politique Security locale active d’un pare-feu PAN-OS."""

import re
from ipaddress import ip_address, ip_network, summarize_address_range
from urllib.parse import urlencode
from xml.etree.ElementTree import ParseError

from defusedxml.common import DefusedXmlException
from defusedxml.ElementTree import fromstring

import engine

ANY_NETWORKS = ("0.0.0.0/0", "::/0")
DEFAULT_ACTIONS = {"intrazone-default": "allow", "interzone-default": "deny"}
BLOCK_ACTIONS = ("deny", "drop", "reset-client", "reset-server", "reset-both")
OBJECT_SECTIONS = ("address", "address-group", "service", "service-group")
INHERITED_POLICY_SECTIONS = {"pre-rulebase", "post-rulebase"}
ACL_FIELDS = frozenset(
    [
        "from",
        "to",
        "source",
        "destination",
        "source-user",
        "source-device",
        "destination-device",
        "application",
        "service",
        "category",
        "hip-profiles",
        "source-hip",
        "destination-hip",
        "action",
        "disabled",
        "log-start",
        "log-end",
        "negate-source",
        "negate-destination",
        "rule-type",
        "schedule",
        "option",
        "description",
        "tag",
        "group-tag",
        "log-setting",
        "profile-setting",
    ]
)
DEFAULT_FIELDS = frozenset(
    [
        "action",
        "log-start",
        "log-end",
        "description",
        "tag",
        "group-tag",
        "log-setting",
        "profile-setting",
    ]
)


def _show(client, xpath, serial=None):
    query = urlencode({"type": "config", "action": "show", "xpath": xpath})
    if serial is not None:
        if not isinstance(serial, str) or not re.fullmatch(
            r"[a-zA-Z0-9-]{1,64}", serial
        ):
            raise ValueError("Numéro de série Panorama invalide.")
        query += "&target=" + serial
    payload = client.request(
        "GET", f"/api/?{query}", headers={"X-PAN-KEY": client.secret}
    )
    try:
        root = fromstring(payload, forbid_dtd=True)
    except ParseError, DefusedXmlException:
        raise ValueError("PAN-OS : réponse XML invalide.") from None
    if root.tag != "response" or root.get("status") != "success":
        raise ValueError("PAN-OS : lecture de la configuration active refusée.")
    if len(root) != 1 or root[0].tag != "result":
        raise ValueError("PAN-OS : résultat XML absent ou inattendu.")
    result = root[0]
    for attribute in ("count", "total-count"):
        if attribute in result.attrib and result.get(attribute) != str(len(result)):
            raise ValueError("PAN-OS : réponse de configuration incomplète.")
    return result


def _children(node):
    children = {}
    if node is not None:
        for child in node:
            if child.tag in children:
                raise ValueError("PAN-OS : champ XML dupliqué.")
            children[child.tag] = child
    return children


def _entries(node):
    entries = {}
    if node is not None:
        for entry in node:
            name = entry.get("name")
            if entry.tag != "entry" or not name or name in entries:
                raise ValueError("PAN-OS : entrée XML sans nom ou dupliquée.")
            entries[name] = entry
    return entries


def _scalar(node):
    value = (node.text or "").strip()
    if len(node) or not value:
        raise ValueError("PAN-OS : valeur XML simple attendue.")
    return value


def _value(fields, key, default=None):
    return _scalar(fields[key]) if key in fields else default


def _members(node):
    if not len(node) or (node.text or "").strip():
        raise ValueError("PAN-OS : liste de membres vide ou invalide.")
    if any(member.tag != "member" or member.attrib for member in node):
        raise ValueError("PAN-OS : membre XML inattendu.")
    return tuple(_scalar(member) for member in node)


def _flag(fields, key, default="no"):
    value = _value(fields, key, default)
    if value not in ("yes", "no"):
        raise ValueError(f"PAN-OS : valeur booléenne invalide pour {key}.")
    return value == "yes"


def _network(token):
    if "%" in token:
        raise ValueError("PAN-OS : identifiant de portée IPv6 non pris en charge.")
    if "-" in token:
        first, last = token.split("-", 1)
        try:
            return tuple(
                str(net)
                for net in summarize_address_range(ip_address(first), ip_address(last))
            )
        except TypeError:
            raise ValueError(
                "PAN-OS : familles différentes dans une plage d’adresses."
            ) from None
    return (str(ip_network(token, strict=False)),)


def _address(fields):
    values = fields.keys() - {"description", "tag", "disable-override"}
    if values == {"ip-netmask"}:
        value = _value(fields, "ip-netmask")
        if "-" in value:
            raise ValueError("PAN-OS : préfixe IP attendu dans ip-netmask.")
        return _network(value)
    if values == {"ip-range"}:
        return _network(_value(fields, "ip-range"))
    raise ValueError("PAN-OS : type d’objet d’adresse non pris en charge.")


def _service(fields):
    protocols = _children(fields.get("protocol"))
    if len(protocols) != 1:
        raise ValueError("PAN-OS : protocole de service absent ou ambigu.")
    protocol, node = next(iter(protocols.items()))
    options = _children(node)
    if (
        protocol not in ("tcp", "udp")
        or options.keys() - {"port", "source-port", "override"}
        or _value(options, "source-port", "0-65535") != "0-65535"
        or "port" not in options
    ):
        raise ValueError(
            "PAN-OS : protocole ou restriction de port source non modélisable."
        )
    ports = []
    for token in _value(options, "port").split(","):
        token = token.strip()
        if not re.fullmatch(r"[0-9]{1,5}(?:-[0-9]{1,5})?", token):
            raise ValueError("PAN-OS : port de destination invalide.")
        first, sep, last = token.partition("-")
        if not 0 <= int(first) <= int(last if sep else first) <= 65535:
            raise ValueError("PAN-OS : plage de destination invalide.")
        # Le moteur ne simule que les ports de destination 1 à 65535.
        if int(last if sep else first) > 0:
            ports.append(
                (protocol, f"{max(1, int(first))}-{int(last)}" if sep else first)
            )
    return tuple(ports)


class _Objects:
    """Résout les références locales et partagées à la demande."""

    def __init__(self, shared, local, kind):
        self.kind = kind
        self.entries = {}
        self.cache = {}
        for scope in (shared, local):
            objects = _entries(scope.get(kind))
            groups = _entries(scope.get(kind + "-group"))
            if objects.keys() & groups.keys():
                raise ValueError("PAN-OS : nom d’objet ou de groupe ambigu.")
            self.entries.update(
                (name, (False, entry)) for name, entry in objects.items()
            )
            self.entries.update((name, (True, entry)) for name, entry in groups.items())

    def resolve(self, tokens, chain=()):
        results = {}
        for token in tokens:
            for value in self._resolve(token, chain):
                results[value] = None
                if len(results) > engine.MAX_RULES:
                    raise ValueError("PAN-OS : limite d’expansion des objets dépassée.")
        return tuple(results)

    def _resolve(self, token, chain):
        if token in chain or len(chain) >= 50:
            raise ValueError("PAN-OS : cycle ou profondeur excessive de groupes.")
        if token in self.cache:
            return self.cache[token]
        if token == "any":
            return ANY_NETWORKS if self.kind == "address" else (("any", "any"),)
        if token not in self.entries:
            if self.kind == "address":
                try:
                    return _network(token)
                except ValueError:
                    raise ValueError(
                        "PAN-OS : adresse ou objet statique introuvable."
                    ) from None
            if token == "service-http":
                return (("tcp", "80"), ("tcp", "8080"))
            if token == "service-https":
                return (("tcp", "443"),)
            raise ValueError(
                "PAN-OS : service statique introuvable ou application-default."
            )
        is_group, node = self.entries[token]
        fields = _children(node)
        if is_group:
            key = "static" if self.kind == "address" else "members"
            if fields.keys() - {"description", "tag", "disable-override"} != {key}:
                raise ValueError("PAN-OS : seul un groupe statique est pris en charge.")
            result = self.resolve(_members(fields[key]), (*chain, token))
        else:
            result = _address(fields) if self.kind == "address" else _service(fields)
        self.cache[token] = result
        return result


def _options(options):
    if not isinstance(options, dict) or options.keys() - {
        "vsys",
        "from_zone",
        "to_zone",
    }:
        raise ValueError("PAN-OS : options attendues vsys, from_zone et to_zone.")
    vsys = options.get("vsys", "vsys1")
    if not isinstance(vsys, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,63}", vsys):
        raise ValueError("PAN-OS : nom de vsys invalide.")
    zones = options.get("from_zone"), options.get("to_zone")
    if ("from_zone" in options or "to_zone" in options) and not all(
        isinstance(z, str)
        and bool(z)
        and z.isprintable()
        and z.strip() == z
        and z != "any"
        for z in zones
    ):
        raise ValueError("PAN-OS : fournir ensemble les deux noms de zones explicites.")
    return vsys, zones


def _matches_zone(fields, direction, zone):
    if direction not in fields:
        raise ValueError("PAN-OS : zone source ou destination absente.")
    members = _members(fields[direction])
    if members == ("any",):
        return True
    if zone is None:
        raise ValueError("PAN-OS : une règle zonée exige from_zone et to_zone.")
    return zone in members


def _flags(fields, action_default=None):
    action = _value(fields, "action", action_default)
    if action != "allow" and action not in BLOCK_ACTIONS:
        raise ValueError("PAN-OS : action Security inconnue.")
    log_start = _flag(fields, "log-start")
    log_end = _flag(fields, "log-end", "no" if action_default is not None else "yes")
    return {
        "action": "allow" if action == "allow" else "deny",
        "enabled": not _flag(fields, "disabled"),
        "log": log_start or log_end,
    }


def _variants(fields, addresses, services):
    unsupported = fields.keys() - ACL_FIELDS
    if unsupported:
        raise ValueError("PAN-OS : champ de règle Security non reconnu.")
    for key in (
        "application",
        "source-user",
        "source-device",
        "destination-device",
        "category",
        "hip-profiles",
        "source-hip",
        "destination-hip",
    ):
        if key in fields and _members(fields[key]) != ("any",):
            raise ValueError(f"PAN-OS : filtre {key} non modélisable.")
    if _flag(fields, "negate-source") or _flag(fields, "negate-destination"):
        raise ValueError("PAN-OS : négation d’adresse non modélisable.")
    if _value(fields, "schedule", "none") != "none":
        raise ValueError("PAN-OS : horaire non modélisable.")
    if not {"source", "destination", "service", "application"} <= fields.keys():
        raise ValueError("PAN-OS : critères Security obligatoires absents.")
    src = addresses.resolve(_members(fields["source"]))
    dst = addresses.resolve(_members(fields["destination"]))
    svc = services.resolve(_members(fields["service"]))
    dst_by_family = {False: [], True: []}
    for target in dst:
        dst_by_family[":" in target].append(target)
    for source in src:
        for target in dst_by_family[":" in source]:
            for proto, port in svc:
                yield source, target, proto, port


def _append(rules, device, name, flags, variants, reserved, origin=None):
    """Développe une règle à sa place et borne le produit cartésien."""
    for index, (source, target, protocol, port) in enumerate(variants, start=1):
        if len(rules) >= engine.MAX_RULES:
            raise ValueError("PAN-OS : limite de règles normalisées dépassée.")
        key = name
        if index > 1:
            suffix = f" [{index}]"
            key = name + suffix
            while key in reserved:
                key += "+"
            reserved.add(key)
        row = dict(
            flags,
            device=device,
            id=key,
            src=source,
            dst=target,
            proto=protocol,
            port=port,
            owner="",
        )
        if origin is not None:
            row["origin"] = origin.copy()
        rules.append(row)


def fetch(client, options):
    """Produit une projection IPv4/IPv6, avec filtrage facultatif par zones."""
    if not isinstance(options, dict) or ("target" in options and not options["target"]):
        raise ValueError("Options Panorama invalides.")
    options = options.copy()
    serial = options.pop("target", None)
    vsys, zones = _options(options)
    local_path = f"/config/devices/entry/vsys/entry[@name='{vsys}']"
    xpath = "|".join(
        (local_path, *(f"/config/shared/{tag}" for tag in OBJECT_SECTIONS))
    )
    result = _children(_show(client, xpath, serial))
    local_entry = result.pop("entry", None)
    if local_entry is None or local_entry.get("name") != vsys:
        raise ValueError("PAN-OS : système virtuel demandé introuvable.")
    local = _children(local_entry)
    rulebase = _children(local.get("rulebase"))
    # Une couche Panorama visible peut changer l'ordre ou la règle implicite.
    # Refuser une réponse mixte avant de produire une projection locale.
    if INHERITED_POLICY_SECTIONS & (result.keys() | local.keys() | rulebase.keys()):
        raise ValueError("PAN-OS : couches Panorama héritées non prises en charge.")
    if result.keys() - set(OBJECT_SECTIONS):
        raise ValueError("PAN-OS : résultat d’objets partagés inattendu.")
    if zones[0] is not None and not set(zones) <= _entries(local.get("zone")).keys():
        raise ValueError("PAN-OS : zone absente du système virtuel demandé.")
    addresses = _Objects(result, local, "address")
    services = _Objects(result, local, "service")
    security = _children(rulebase.get("security"))
    default_security = _children(rulebase.get("default-security-rules"))
    if (security.keys() | default_security.keys()) - {"rules"}:
        raise ValueError("PAN-OS : structure de la politique Security inattendue.")
    entries = _entries(security.get("rules"))
    defaults = _entries(default_security.get("rules"))
    if defaults.keys() - DEFAULT_ACTIONS.keys():
        raise ValueError("PAN-OS : règle Security implicite inconnue.")
    reserved = entries.keys() | DEFAULT_ACTIONS.keys()
    rules = []
    same_zone = zones[0] == zones[1]
    for name, entry in entries.items():
        fields = _children(entry)
        if not _matches_zone(fields, "from", zones[0]) or not _matches_zone(
            fields, "to", zones[1]
        ):
            continue
        rule_type = _value(fields, "rule-type", "universal")
        if rule_type != "universal":
            if zones[0] is None or rule_type not in ("intrazone", "interzone"):
                raise ValueError(
                    "PAN-OS : type de règle non modélisable sans contexte de zones."
                )
            if same_zone != (rule_type == "intrazone"):
                continue
        _append(
            rules,
            client.device,
            name,
            _flags(fields),
            _variants(fields, addresses, services),
            reserved,
            {
                "vendor": "PAN-OS",
                "ref": entry.get("uuid") or name,
            },
        )
    if zones[0] is not None:
        name = "intrazone-default" if same_zone else "interzone-default"
        if name in entries:
            raise ValueError("PAN-OS : collision avec une règle Security prédéfinie.")
        fields = _children(defaults.get(name))
        if fields.keys() - DEFAULT_FIELDS:
            raise ValueError(
                "PAN-OS : variante de règle implicite non prise en charge."
            )
        variants = ((network, network, "any", "any") for network in ANY_NETWORKS)
        _append(
            rules,
            client.device,
            name,
            _flags(fields, DEFAULT_ACTIONS[name]),
            variants,
            reserved,
        )
    return engine.normalize(rules)
