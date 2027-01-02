# SPDX-License-Identifier: GPL-3.0-only
"""Valider hors ligne les paramètres publics des collectes planifiées."""

import re
from copy import deepcopy
from ipaddress import ip_address

import device_drivers
import engine
import routing
from connectors import bigip, fortigate, fortiroutes, panos, panroutes, snsroutes
from vendors import check, fields

_DOMAINS = {"chassis", "route_domain", "domains"}
_PRIVATE = {
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "clientsecret",
    "apisecret",
    "xpankey",
    "xf5authtoken",
    "refreshtoken",
    "bearer",
    "apitoken",
    "authorization",
    "username",
    "privatekey",
    "credential",
    "credentials",
    "accesskey",
    "accesstoken",
}


def _public(data):
    """Les cartes d’objets locales ne doivent pas héberger de champs d’accès."""
    if isinstance(data, dict):
        for key, value in data.items():
            check(
                isinstance(key, str)
                and re.sub("[^a-z0-9]", "", key.lower()) not in _PRIVATE,
                "Champ d’accès interdit dans les options.",
            )
            _public(value)
    elif isinstance(data, list):
        for entry in data:
            _public(entry)


def _gateways(options):
    mapping = options["gateways"]
    check(
        isinstance(mapping, dict) and len(mapping) <= routing.MAX_ROUTES,
        "Passerelles invalides.",
    )
    return mapping.items()


def _bigip(scope, options, context, device):
    fields(
        options,
        "virtuals" if scope == "config" else "gateways",
        "chassis route_domain domains",
    )
    domains = options.keys() & _DOMAINS
    check(
        not domains or domains == _DOMAINS, "Configuration de Route Domain incomplète."
    )
    if context:
        check(
            str(options.get("route_domain", "")) == context,
            "Route Domain incompatible avec la fiche.",
        )
    if domains:
        selected = bigip._domain_id(options["route_domain"])
        engine._label(options["chassis"], "chassis")
        mapping = options["domains"]
        check(
            isinstance(mapping, dict) and str(selected) in mapping,
            "Route Domain sans équipement associé.",
        )
        for key, name in mapping.items():
            check(re.fullmatch(r"0|[1-9][0-9]{0,4}", key))
            bigip._domain_id(int(key))
            check(engine._label(name, "device") == name)
        check(len(set(mapping.values())) == len(mapping))
        if device is not None:
            check(
                mapping[str(selected)] == device,
                "Le Route Domain doit désigner cette fiche.",
            )
    if scope == "config":
        names = options["virtuals"]
        check(
            isinstance(names, list) and len(names) <= 128 and (names or domains),
            "Liste des VIP requise.",
        )
        for name in names:
            bigip._name(name)
        check(len(set(names)) == len(names), "VIP dupliquée.")
        return
    seen = set()
    for literal, target in _gateways(options):
        address, domain = bigip._domain_suffix(literal)
        check(domains or domain is None, "Suffixe sans Route Domain.")
        key = (
            ip_address(address),
            domain if domain is not None else options.get("route_domain"),
        )
        check(
            key not in seen
            and engine._label(target, "gateway") == target
            and target != device,
            "Association de passerelle invalide.",
        )
        seen.add(key)


def _sns(scope, options):
    if scope == "config":
        fields(options, "", "family networks services")
    else:
        fields(options, "gateways", "family networks gateway_objects")
    check(options.get("family", "ipv4") in ("ipv4", "ipv6"), "Famille SNS invalide.")
    for name, validator in (
        ("networks", snsroutes._prefix),
        ("gateway_objects", snsroutes._address),
        ("services", engine._ports),
    ):
        for key, value in snsroutes._mapping(options, name).items():
            engine._label(key, name)
            validator(value)
    for address, target in snsroutes._mapping(options, "gateways").items():
        snsroutes._address(address)
        engine._label(target, "next_hop")


def validate(kind, scope, options, context, *, device=None):
    """Refuser les paramètres invalides sans réafficher une valeur saisie par erreur."""
    try:
        return _validate(kind, scope, options, context, device)
    except ValueError, TypeError, RecursionError, OverflowError:
        # ipaddress peut inclure dans son erreur le texte brut de la valeur.
        section = "routage" if scope == "routes" else "configuration"
        raise ValueError(
            f"Options de {section} invalides. Vérifiez le contexte, les champs autorisés et les valeurs. Les identifiants doivent rester hors des options."
        ) from None


def _validate(kind, scope, options, context, device):
    """Ne pas conserver les options d’une autre technologie ou d’un autre périmètre."""
    check(
        kind in device_drivers.KINDS
        and scope in ("config", "routes")
        and isinstance(options, dict),
        "Collecte non prise en charge.",
    )
    _public(options)
    opts = deepcopy(options)
    if kind == "fortigate":
        if context:
            check(
                opts.setdefault("vdom", context) == context,
                "VDOM incompatible avec la fiche.",
            )
        if scope == "config":
            fortigate._options(opts)
        else:
            fortiroutes._options(opts, device)
    elif kind == "panos":
        if scope == "config":
            if context:
                check(
                    opts.setdefault("vsys", context) == context,
                    "VSYS incompatible avec la fiche.",
                )
            panos._options(opts)
        else:
            fields(opts, "virtual_router gateways", "context_links")
            vr = opts["virtual_router"]
            check(
                isinstance(vr, str) and re.fullmatch(r"[a-zA-Z0-9_.-]{1,63}", vr),
                "Routeur virtuel PAN-OS invalide.",
            )
            for ip, name in _gateways(opts):
                check(
                    "%" not in ip
                    and str(ip_address(ip)) == ip
                    and engine._label(name, "gateway") == name
                    and name != device,
                    "Passerelle PAN-OS invalide.",
                )
            panroutes._context_links(opts.get("context_links", []), device)
    elif kind == "bigip":
        _bigip(scope, opts, context, device)
    else:
        _sns(scope, opts)
    return opts


def read(client, kind, scope, options):
    """Retourner les données et le mode de rapprochement attendu par submit_change."""
    opts = validate(kind, scope, options, "", device=client.device)
    kwargs = {}
    if kind == "bigip":
        kwargs = {"ltm": True, "domains": opts.get("domains")}
    elif kind == "fortigate":
        kwargs["vdom"] = opts.get("vdom", "root")
    if scope == "config":
        if kind == "panos":
            kwargs["pan_options"] = opts
        return device_drivers.fetch(client, kind, opts), kwargs
    if kind == "bigip":
        # Ne pas relire ni remplacer les VIP. La projection LTM ne remplace
        # que les routes statiques et vérifie aussi le parent du Route Domain.
        domains = bigip._Domains(client, opts) if "domains" in opts else None
        routes = bigip._routes(client, opts["gateways"], domains)
        check(routes, "Aucune route statique BIG-IP reçue.")
        incoming = {"virtuals": [], "routes": routes}
        if domains:
            incoming["profile"] = domains.profile
        return incoming, kwargs
    driver, module = {
        "fortigate": ("fortiroutes", fortiroutes),
        "panos": ("panroutes", panroutes),
        "stormshield": ("snsroutes", snsroutes),
    }[kind]
    if kind == "panos":
        kwargs["virtual_router"] = opts["virtual_router"]
    kwargs["route_driver"] = driver
    routes = module.fetch(client, opts)
    check(routes, "Aucune route reçue.")
    return routes, kwargs
