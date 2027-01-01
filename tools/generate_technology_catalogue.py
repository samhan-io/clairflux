# SPDX-License-Identifier: GPL-3.0-only
"""Générer les fiches de catalogue depuis les profils déclarés."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "static" / "targets.json"
OUTPUT = ROOT / "docs" / "catalogue.md"

# Conserver l'exécution directe depuis tools, en plus du mode module.
if not __package__:
    sys.path.insert(0, str(ROOT))

from equipment_drivers import EQUIPMENT_DRIVERS, transports  # noqa: E402

# Les clés suivent les pilotes du registre. Les fiches liées décrivent
# le sous-ensemble lu par chacun et les paramètres de collecte.
API_SCOPES = {
    "bigip": (
        "VIP, pools, membres, Route Domains et routes statiques sur option",
        "Automap et SNAT à plusieurs adresses restent indéterminés",
        "api-bigip.md",
    ),
    "fortigate": (
        "politiques IPv4 et IPv6, objets et services du VDOM",
        "Le NAT de politique est exclu",
        "api-fortigate.md",
    ),
    "fortiroutes": ("routes actives IPv4 et IPv6", "VRF 0", "api-fortiroutes.md"),
    "fortimanager": (
        "politiques actives d’un FortiGate géré par proxy CMDB",
        "Les paquets de politiques en préparation sont exclus",
        "api-fortimanager.md",
    ),
    "panos": (
        "règles Security IPv4 et IPv6 et objets du VSYS",
        "Renseigner les zones. Les règles héritées sont exclues",
        "api-panos.md",
    ),
    "panroutes": (
        "routes actives et liens inter-VSYS déclarés",
        "Routeur virtuel classique",
        "api-panroutes.md",
    ),
    "stormshield": (
        "filtrage local actif",
        "Renseigner les correspondances d’objets",
        "api-stormshield.md",
    ),
    "snsroutes": (
        "routes statiques IPv4 et IPv6 configurées",
        "La table dynamique est exclue",
        "api-snsroutes.md",
    ),
    "ios": (
        "une ACL IPv4 étendue nommée",
        "Documenter séparément l’association aux interfaces",
        "api-ios.md",
    ),
}
SSH_SCOPES = {
    "fortinet-fortigate": (
        "version, numéro de série, VDOM et sous-ensemble de la politique IPv4",
        "Mode politique expérimental, limité aux objets prédéfinis `all` et `ALL`",
        "collecte-ssh.md",
    ),
}


def registry_lines(profile_id, enabled):
    """Ne pas transposer les capacités d'un pilote à un profil voisin."""
    if not enabled:
        return ["- Collecte via le registre. Aucun pilote natif associé."]
    lines = [f"- Transports du registre. {', '.join(enabled).upper()}."]
    for driver in EQUIPMENT_DRIVERS[profile_id]:
        data, limit, doc = API_SCOPES[driver]
        lines.append(f"- API · `{driver}` · {data}. {limit}. [Périmètre]({doc})")
    if "ssh" in enabled:
        data, limit, doc = SSH_SCOPES[profile_id]
        lines.append(f"- SSH · {data}. {limit}. [Périmètre]({doc})")
    if "bigip" in EQUIPMENT_DRIVERS[profile_id]:
        lines.extend(
            (
                "- Diagnostic supplémentaire · [relevé des profils et échéances TLS par API](bigip-tls.md).",
                "- Diagnostic supplémentaire · [échecs de négociation LTM par API ou syslog](f5-tls-events.md).",
            )
        )
    return lines


def render(records):
    """Associer les capacités du registre à chaque profil par son identifiant."""
    supported = transports()
    lines = [
        "# Catalogue des technologies",
        "",
        "Les profils et versions cibles viennent de [static/targets.json](../static/targets.json). Les transports viennent du [registre des pilotes](../equipment_drivers.py). Les données lues et leurs limites renvoient à la fiche de chaque pilote.",
        "",
        "Les versions cibles servent de références de conception. La qualification sur équipement reste à documenter dans la [matrice de compatibilité](compatibilite.md). Pour les connecteurs en ligne de commande et les formats d’import, consulter la [collecte](collecte.md) et les [imports](../IMPORTS.md).",
        "",
        f"Profils recensés : {len(records)}.",
        "",
        "Pour régénérer ce fichier depuis la racine du dépôt, exécuter `python -m tools.generate_technology_catalogue`.",
        "",
    ]
    seen = set()
    for item in records:
        required = ("id", "vendor", "product", "versions", "kind")
        if any(
            not isinstance(item.get(key), str) or not item[key].strip()
            for key in required
        ):
            raise ValueError(f"Profil incomplet : {item!r}")
        if item["id"] in seen:
            raise ValueError(f"Identifiant de profil en double : {item['id']}")
        seen.add(item["id"])
        version = item["versions"].strip()
        version_display = (
            "Inconnue (non précisée dans la source)"
            if version.casefold() in {"non précisée", "non precisee", "inconnue"}
            else version
        )
        lines.extend(
            [
                f"## {item['vendor']} — {item['product']}",
                "",
                f"- Identifiant déclaré : `{item['id']}`",
                f"- Catégorie déclarée : `{item['kind']}`",
                f"- Versions déclarées : {version_display}",
                *registry_lines(item["id"], supported.get(item["id"], [])),
                "",
            ]
        )
    return "\n".join(lines)


def build():
    records = json.loads(SOURCE.read_text(encoding="utf-8"))
    OUTPUT.write_text(render(records), encoding="utf-8")


if __name__ == "__main__":
    build()
