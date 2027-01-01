# SPDX-License-Identifier: GPL-3.0-only
"""Générer les fiches de catalogue depuis les profils déclarés."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "static" / "targets.json"
OUTPUT = ROOT / "docs" / "catalogue.md"


def render(records):
    """Rendre une fiche par profil sans compléter les champs absents."""
    lines = [
        "# Catalogue des technologies",
        "",
        "Généré depuis [static/targets.json](../static/targets.json). Les valeurs ci-dessous reprennent les champs déclarés dans ce fichier. Une version absente ou indiquée comme non précisée reste inconnue. Ce catalogue décrit des profils d’inventaire et ne prouve ni la présence d’un connecteur ni la qualification d’une version.",
        "",
        f"Profils recensés : {len(records)}.",
        "",
    ]
    seen = set()
    for item in records:
        required = ("id", "vendor", "product", "versions", "kind")
        if any(not isinstance(item.get(key), str) or not item[key].strip() for key in required):
            raise ValueError(f"Profil incomplet : {item!r}")
        if item["id"] in seen:
            raise ValueError(f"Identifiant de profil en double : {item['id']}")
        seen.add(item["id"])
        version = item["versions"].strip()
        version_display = "Inconnue (non précisée dans la source)" if version.casefold() in {"non précisée", "non precisee", "inconnue"} else version
        lines.extend([
            f"## {item['vendor']} — {item['product']}",
            "",
            f"- Identifiant déclaré : `{item['id']}`",
            f"- Catégorie déclarée : `{item['kind']}`",
            f"- Versions déclarées : {version_display}",
            "- Transport pris en charge : inconnu depuis cette source.",
            "- Modèles ou firmwares qualifiés : inconnus depuis cette source.",
            "- Données collectées et limites du profil : inconnues depuis cette source.",
            "",
        ])
    return "\n".join(lines)


def build():
    records = json.loads(SOURCE.read_text(encoding="utf-8"))
    OUTPUT.write_text(render(records), encoding="utf-8")


if __name__ == "__main__":
    build()
