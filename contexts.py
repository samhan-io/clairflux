# SPDX-License-Identifier: GPL-3.0-only
"""Séparation des tables locales et franchissement explicite entre contextes.

Les identifiants de contexte ont une portée locale au châssis. Les zones
External décrivent la liaison PAN-OS déclarée, les règles de chaque VSYS
doivent déjà être sélectionnées pour les zones correspondantes.
"""

import engine

ZONE_FIELDS = {"from_zone", "to_zone"}
PROFILE_FIELDS = {
    *ZONE_FIELDS,
    "chassis",
    "vdom",
    "vsys",
    "virtual_router",
    "route_domain",
    "parent",
    "strict_isolation",
}
LINK_FIELDS = ("vdom_link", "context_link", "source_zone", "target_zone")
FAMILIES = {
    "fortinet-fortigate": ("vdom", {"vdom"}, {"firewall"}),
    "palo-alto-panos": ("vsys", {"vsys", "virtual_router", *ZONE_FIELDS}, {"firewall"}),
    "f5-bigip-ltm": (
        "route_domain",
        {"route_domain", "parent", "strict_isolation"},
        {"router", "bigip"},
    ),
}


def domain_id(value):
    if type(value) is not int or not 0 <= value <= 65534:
        raise ValueError("Identifiant de Route Domain invalide.")
    return value


def profile(node, kind, mode):
    """Refuser les mélanges de modèles et les contextes partiellement déclarés."""
    fields = PROFILE_FIELDS.intersection(node)
    if not fields:
        return {}
    family = FAMILIES.get(engine._label(node.get("technology"), "technology"))
    if not family:
        raise ValueError("Technologie de contexte inconnue.")
    key, accepted, kinds = family
    if fields - {"chassis"} - accepted or kind not in kinds:
        raise ValueError("Profil incompatible avec le contexte.")
    result = {"chassis": engine._label(node.get("chassis"), "chassis")}
    if key == "route_domain":
        result[key] = domain_id(node.get(key))
        strict = node.get("strict_isolation", True)
        if type(strict) is not bool:
            raise ValueError("Isolation stricte non booléenne.")
        result["strict_isolation"] = strict
        if "parent" in node:
            result["parent"] = engine._label(node["parent"], "parent")
    else:
        if key == "vsys" and mode != "rules":
            raise ValueError("Un VSYS exige sa propre politique de filtrage.")
        if fields & ZONE_FIELDS and not ZONE_FIELDS <= fields:
            raise ValueError("Le profil PAN-OS exige les deux zones de la politique.")
        for field in sorted((accepted - ZONE_FIELDS) | (fields & ZONE_FIELDS)):
            result[field] = engine._label(node.get(field), field)
    return result


def same_chassis(src, dst):
    return "chassis" in src and src["chassis"] == dst.get("chassis")


def validate(profiles, routes):
    """Valider les références après le chargement de toutes les tables."""
    chassis = {}
    seen = set()
    for profile in profiles.values():
        if "chassis" not in profile:
            continue
        name = profile["chassis"]
        technology = profile["technology"]
        if chassis.setdefault(name, technology) != technology:
            raise ValueError("Technologies incompatibles sur le même châssis.")
        key = FAMILIES[technology][0]
        identity = (name, profile[key])
        if identity in seen:
            raise ValueError(f"Contexte {key} dupliqué sur le même châssis.")
        seen.add(identity)
        if "parent" in profile and not same_chassis(
            profile, profiles.get(profile["parent"], {})
        ):
            raise ValueError("Domaine parent absent ou hors châssis.")

    # Parcours itératif pour les longues chaînes, sans limite de récursion.
    checked = set()
    for device in profiles:
        path = set()
        while device not in checked and "parent" in profiles[device]:
            if device in path:
                raise ValueError("Cycle entre domaines parents.")
            path.add(device)
            device = profiles[device]["parent"]
        checked.update(path)

    bindings = {}
    for route in routes:
        device, peer = route["device"], route["next_hop"]
        src, dst = profiles.get(device, {}), profiles.get(peer, {})
        supplied = set(LINK_FIELDS).intersection(route)
        if route.get("protocol") == "vdom_transit" and "vdom_link" not in supplied:
            raise ValueError("Préfixe de transit sans lien inter-VDOM.")
        if not same_chassis(src, dst) or device == peer:
            if supplied:
                raise ValueError("Liaison interne hors châssis ou sans pair distinct.")
            continue
        if "vdom" in src:
            expected = {"vdom_link"}
        elif "vsys" in src:
            expected = {"context_link", "source_zone", "target_zone"}
            if any(
                route.get(zone, "").lower() == "any"
                for zone in ("source_zone", "target_zone")
            ):
                raise ValueError(
                    "Le transit entre VSYS exige deux zones External explicites."
                )
            if ("to_zone" in src and src["to_zone"] != route.get("source_zone")) or (
                "from_zone" in dst and dst["from_zone"] != route.get("target_zone")
            ):
                raise ValueError(
                    "Zone External incompatible avec la politique du VSYS."
                )
            if (
                src["virtual_router"] != dst["virtual_router"]
                and route.get("protocol", "static") != "static"
            ):
                raise ValueError(
                    "Le transit entre Virtual Routers requiert une route statique."
                )
        else:
            expected = {"context_link"}
        if supplied != expected:
            raise ValueError(
                "Liaison interne absente ou incompatible avec les contextes."
            )
        binding = (device, route.get("vdom_link") or route["context_link"])
        value = (peer, route.get("source_zone"), route.get("target_zone"))
        if bindings.setdefault(binding, value) != value:
            raise ValueError("Liaison interne ambiguë.")


def domain_index(profiles):
    """Indexer les membres par châssis pour les grands pools."""
    return {
        (node["chassis"], node["route_domain"]): device
        for device, node in profiles.items()
        if "route_domain" in node
    }


def domain_device(profiles, device, number, index=None):
    """Résoudre un suffixe %ID sur le seul BIG-IP concerné."""
    src = profiles[device]
    if "route_domain" in src:
        if index is None:
            index = domain_index(profiles)
        peer = index.get((src["chassis"], number))
        if peer is not None:
            return peer
    raise ValueError("Domaine de membre absent du BIG-IP.")


def transition(profiles, device, peer, reason, route=None):
    """Décrire une traversée sans inventer une route lors du repli parent."""
    src, dst = profiles[device], profiles[peer]
    if "vsys" in src:
        return {
            "type": "vsys",
            "from": src["vsys"],
            "to": dst["vsys"],
            "name": route["context_link"],
            "reason": reason,
            "source_zone": route["source_zone"],
            "target_zone": route["target_zone"],
            "source_router": src["virtual_router"],
            "target_router": dst["virtual_router"],
        }
    name = (
        route["context_link"]
        if reason == "route"
        else {"parent": "Domaine parent", "member": "Membre du pool"}[reason]
    )
    link = {
        "type": "route_domain",
        "from": f"RD {src['route_domain']}",
        "to": f"RD {dst['route_domain']}",
        "name": name,
        "reason": reason,
    }
    # Le parent déclaré fait exception. Hors de ce lien les deux domaines
    # doivent autoriser le franchissement (BIG-IP, About strict isolation).
    if src.get("parent") != peer and (
        src["strict_isolation"] or dst["strict_isolation"]
    ):
        link["blocked"] = True
    return link
