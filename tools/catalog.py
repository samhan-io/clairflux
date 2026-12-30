# SPDX-License-Identifier: GPL-3.0-only
"""Construire les fiches publiques depuis la matrice Markdown du dépôt."""

import json
from html import escape
from pathlib import Path
from urllib.parse import urljoin

ROOT = Path(__file__).resolve().parents[1]
DOC = "https://github.com/samhan-io/clairflux/blob/main/docs/"


def build():
    folder = ROOT / "site/compatibilite"
    folder.mkdir(exist_ok=True)
    source = (ROOT / "docs/compatibilite.md").read_text(encoding="utf-8-sig")
    cards = []
    for row in [line for line in source.splitlines() if line.startswith("|")][2:]:
        name, config, routes, version, scope, link = [
            escape(v.strip()) for v in row.strip("|").split("|")
        ]
        url = urljoin(DOC, link.split("](")[1][:-1])
        mode = (
            "API SSH"
            if "SSH" in config
            else "API"
            if "API" in config
            else config.split()[0]
        )
        cards.append(f"""<article data-mode="{mode}"><small>{mode}</small><h2>{name}</h2>
        <dl><dt>Configuration</dt><dd>{config}</dd><dt>Routage</dt><dd>{routes}</dd>
        <dt>Référence</dt><dd>{version}</dd></dl><p>{scope}</p>
        <a href="{url}">Fiche technique ↗</a></article>""")
    records = json.loads((ROOT / "static/targets.json").read_text(encoding="utf-8"))
    for item in records:
        vendor, product, versions, ref = (
            escape(item[k]) for k in ("vendor", "product", "versions", "id")
        )
        cards.append(f"""<article data-mode="Inventaire"><small>Inventaire · cible</small><h2>{vendor} {product}</h2>
        <dl><dt>Versions visées</dt><dd>{versions}</dd></dl><p>Profil {ref}. Modèle et version déclaratifs. Aucun build qualifié. Voir les fiches des pilotes pour la lecture native éventuelle.</p>
        <a href="{DOC}inventaire.md">Format de collecte ↗</a></article>""")
    template = (ROOT / "tools/catalog.html").read_text(encoding="utf-8")
    (folder / "index.html").write_text(
        template.replace("<!-- cards -->", "\n".join(cards)), encoding="utf-8"
    )


if __name__ == "__main__":
    build()
