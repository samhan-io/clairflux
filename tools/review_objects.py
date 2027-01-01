# SPDX-License-Identifier: GPL-3.0-only
"""Relever les références configurées aux objets d'un extrait FortiGate."""

import argparse
import json
import re
from collections import defaultdict, deque
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

MAX_BYTES = 5 * 1024**2
TOKEN = re.compile(r'"([^"\\]*+)"|([^\s"\\]+)')
SPACE = re.compile(r"\s*")
SECTIONS = {
    "config firewall address": (
        "adresse",
        "objet",
        {"subnet", "type", "uuid", "comment"},
    ),
    "config firewall addrgrp": (
        "adresse",
        "groupe",
        {"member", "exclude", "exclude-member", "uuid", "comment"},
    ),
    "config firewall service custom": (
        "service",
        "objet",
        {"tcp-portrange", "udp-portrange", "protocol", "comment"},
    ),
    "config firewall service group": (
        "service",
        "groupe",
        {"member", "comment"},
    ),
    "config firewall policy": (
        "",
        "politique",
        {
            "srcintf",
            "dstintf",
            "srcaddr",
            "dstaddr",
            "service",
            "schedule",
            "action",
            "status",
            "logtraffic",
            "name",
            "uuid",
            "comments",
            "nat",
        },
    ),
}
BUILTINS = {("adresse", "all"), ("service", "ALL")}


def _tokens(text, number):
    """Lire les mots CLI et les noms entre guillemets, sans expansion."""
    items = []
    position = SPACE.match(text).end()
    while position < len(text):
        token = TOKEN.match(text, position)
        if not token or (token.end() < len(text) and not text[token.end()].isspace()):
            raise ValueError(f"Ligne {number} · mot CLI non représentable.")
        items.append(token[1] if token[1] is not None else token[2])
        position = SPACE.match(text, token.end()).end()
    return items


def _entries(text):
    """Lire des blocs plats et refuser les commandes ou champs hors périmètre."""
    section = None
    entry = None
    for number, line in enumerate(text.split("\n"), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if section is None and line in SECTIONS:
            section = line
        elif section and entry is None and line == "end":
            section = None
        elif section and entry is None and line.startswith("edit "):
            names = _tokens(line[5:].lstrip(), number)
            if len(names) != 1 or not names[0] or not names[0].isprintable():
                raise ValueError(f"Ligne {number} · nom d’entrée attendu.")
            entry = (names[0], number, {})
        elif entry and line == "next":
            yield SECTIONS[section], *entry
            entry = None
        elif entry and line.startswith("set "):
            field, _, value = line[4:].partition(" ")
            fields = entry[2]
            if field not in SECTIONS[section][2] or field in fields or not value:
                raise ValueError(
                    f"Ligne {number} · champ absent, répété ou hors périmètre."
                )
            fields[field] = (_tokens(value, number), number)
        else:
            raise ValueError(f"Ligne {number} · structure CLI hors périmètre.")
    if section is not None:
        raise ValueError("Bloc incomplet. Vérifier les commandes next et end.")


def _references(values, fields, origin):
    """Émettre un lien pour chaque nom dans un champ de référence connu."""
    for field, family in fields:
        if field in values:
            names, number = values[field]
            if not names or any(not name or not name.isprintable() for name in names):
                raise ValueError(f"Ligne {number} · référence vide ou invalide.")
            for name in dict.fromkeys(names):
                yield (family, name), {**origin, "field": field, "line": number}


def review(raw):
    """Décrire les références directes et la portée des groupes dans le fichier."""
    if len(raw) > MAX_BYTES:
        raise ValueError("Fichier supérieur à 5 Mio.")
    objects = {}
    policies = set()
    links = defaultdict(list)
    members = defaultdict(list)
    for (family, kind, _), name, number, values in _entries(raw.decode("utf-8-sig")):
        origin = {"kind": kind, "name": name, "family": family or None}
        if kind == "politique":
            if name in policies or not re.fullmatch(r"[1-9][0-9]*", name):
                raise ValueError(
                    f"Ligne {number} · identifiant de politique répété ou invalide."
                )
            policies.add(name)
            refs = (
                ("srcaddr", "adresse"),
                ("dstaddr", "adresse"),
                ("service", "service"),
            )
        else:
            key = family, name
            if key in objects or key in BUILTINS:
                raise ValueError(f"Ligne {number} · nom répété ou réservé.")
            objects[key] = {**origin, "line": number}
            refs = (
                (("member", family), ("exclude-member", family))
                if kind == "groupe"
                else ()
            )
        for target, link in _references(values, refs, origin):
            links[target].append(link)
            if kind == "groupe":
                members[family, name].append(target)
    if not objects or not policies:
        raise ValueError("Inclure au moins une définition d’objet et une politique.")

    # Parcours itératif. Chaque objet conserve un témoin et sa distance
    # minimale à une politique, même si plusieurs groupes y conduisent.
    reachable = {
        key: (next(link for link in links[key] if link["kind"] == "politique"), 0)
        for key in objects
        if any(link["kind"] == "politique" for link in links[key])
    }
    queue = deque(reachable)
    while queue:
        group = queue.popleft()
        source, depth = reachable[group]
        for key in members[group]:
            if key in objects and key not in reachable:
                reachable[key] = source, depth + 1
                queue.append(key)

    result = []
    for key, obj in objects.items():
        usage = reachable.get(key)
        state = "sans_reference_dans_export"
        if usage:
            state = "indirect" if usage[1] else "direct"
        elif links[key]:
            state = "groupe_seul"
        result.append(
            {
                **obj,
                "state": state,
                "references": links[key],
                "policy": usage[0] if usage else None,
                "group_depth": usage[1] if usage else None,
            }
        )
    missing = [
        {"family": family, "name": name, "references": links[family, name]}
        for family, name in sorted(links.keys() - objects.keys() - BUILTINS)
    ]
    return {
        "source_sha256": sha256(raw).hexdigest(),
        "reviewed_at": datetime.now(UTC).isoformat(),
        "objects": result,
        "unresolved": missing,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    args = parser.parse_args()
    try:
        with args.config.open("rb") as stream:
            result = review(stream.read(MAX_BYTES + 1))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
