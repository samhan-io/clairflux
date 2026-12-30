# SPDX-License-Identifier: GPL-3.0-only
"""Fusion d’un instantané normalisé dans une proposition locale atomique."""

import adapters
import engine
import routing


def merge(rules, topology, device, document):
    """Les rubriques absentes restent inchangées. Aucun autre appareil n'est remplacé."""
    device = engine._label(device, "device")
    keys = {"profile", "routes", "rules", "nat", "virtuals"}
    if not isinstance(document, dict) or not document or document.keys() - keys:
        raise ValueError("Instantané invalide.")
    target = rules
    if "rules" in document:
        items = document["rules"]
        if not isinstance(items, list) or not items:
            raise ValueError("Politique vide.")
        for item in items:
            if not isinstance(item, dict) or set(item) - {"origin"} != set(
                engine.FIELDS
            ) - {"device"}:
                raise ValueError("Règle invalide.")
            for key in ("src", "dst"):
                if not isinstance(item[key], str):
                    raise ValueError("Adresse invalide.")
                adapters.network(item[key])
        target = engine.normalize(
            [row for row in rules if row["device"] != device]
            + [dict(item, device=device) for item in items]
        )
    new = {**topology, "devices": sorted(set(topology["devices"]) | {device})}
    if "profile" in document:
        profile = document["profile"]
        if (
            not isinstance(profile, dict)
            or "technology" not in profile
            or "filter" not in profile
        ):
            raise ValueError("Profil sans technologie ou mode de filtrage.")
        new["profiles"] = {**topology["profiles"], device: profile}
    elif device not in topology["profiles"]:
        raise ValueError("Profil requis pour le premier relevé.")
    for key in ("routes", "nat", "virtuals"):
        if key in document:
            rows = document[key]
            if not isinstance(rows, list) or any(
                not isinstance(row, dict) or "device" in row for row in rows
            ):
                raise ValueError("Section invalide.")
            new[key] = [r for r in topology[key] if r["device"] != device] + [
                dict(row, device=device) for row in rows
            ]
    return target, routing.normalize(new, target)


def replace_routes(topology, rules, device, routes, static_only):
    """Remplacer les seules familles reçues. Garder les autres sources pour SNS."""
    if (
        device not in topology["devices"]
        or not routes
        or any(r["device"] != device for r in routes)
    ):
        raise ValueError("Équipement non déclaré ou routes absentes.")

    def protocol(r):
        return r.get("protocol", "connected" if r["next_hop"] is None else "static")

    if static_only and any(r["protocol"] != "static" for r in routes):
        raise ValueError("Routes statiques attendues.")

    def key(r):
        return (
            r["device"],
            r["prefix"],
            r["next_hop"],
            protocol(r),
            r.get("vdom_link"),
            r.get("context_link"),
            r.get("source_zone"),
            r.get("target_zone"),
        )

    def family(r):
        return engine._network(r["prefix"], "prefix").version

    families = {family(r) for r in routes}
    previous = [
        r
        for r in topology["routes"]
        if r["device"] == device
        and family(r) in families
        and (not static_only or protocol(r) == "static")
    ]
    updated = routing.normalize(
        {
            **topology,
            "routes": [r for r in topology["routes"] if r not in previous] + routes,
        },
        rules,
    )
    # Une collecte identique ne crée pas une demande à chaque horodatage.
    if {key(r) for r in previous} == {
        key(r)
        for r in updated["routes"]
        if r["device"] == device
        and family(r) in families
        and (not static_only or protocol(r) == "static")
    }:
        return topology
    return updated
