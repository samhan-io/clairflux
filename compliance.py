# SPDX-License-Identifier: GPL-3.0-only
"""Defensive audit report for a normalized ClairFlux IPv4 policy."""

import engine

SCHEMA = "clairflux.audit.v1"
DISCLAIMER = (
    "Rapport de revue technique indicatif. Il ne démontre ni conformité ni certification. "
    "Les correspondances NIST sont des pistes de lecture à valider selon le contexte."
)
_NIST_URL = "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"
_CONTROL_TITLES = {
    "AC-4": "Information Flow Enforcement",
    "AC-6": "Least Privilege",
    "AU-2": "Event Logging",
    "AU-12": "Audit Record Generation",
    "CM-6": "Configuration Settings",
    "CM-8": "System Component Inventory",
}
# Pistes de correspondance seulement: ces contrôles ne sont pas évalués par le moteur.
_CODE_CONTROLS = {
    "broad-access": ("AC-4", "AC-6"),
    "logging-disabled": ("AU-2", "AU-12"),
    "owner-missing": ("CM-8",),
    "duplicate": ("CM-6",),
    "shadowed": ("AC-4", "CM-6"),
}


def _nist_refs(code):
    """Return indicative NIST references for a finding code."""
    return [
        {
            "control": control,
            "title": _CONTROL_TITLES[control],
            "url": _NIST_URL,
        }
        for control in _CODE_CONTROLS.get(code, ())
    ]


def report(rules):
    """Validate policy rows and return a JSON-serializable audit summary.

    Input must use engine's normalized policy schema. Validation is repeated here so
    callers cannot bypass the engine's bounds, types, addresses, or duplicate-ID checks.
    """
    normalized = engine.normalize(rules)
    findings = engine.findings(normalized)
    counts = {severity: 0 for severity in ("high", "medium", "low")}
    enriched = []
    for item in findings:
        entry = dict(item)
        entry["nist_refs"] = _nist_refs(item["code"])
        enriched.append(entry)
        # Engine findings are expected to use the documented severity vocabulary.
        if item["severity"] not in counts:
            raise ValueError("Niveau de gravité inattendu dans les constats.")
        counts[item["severity"]] += 1
    return {
        "schema": SCHEMA,
        "status": "review_required",
        "summary": {
            "rule_count": len(normalized),
            "enabled_count": sum(1 for rule in normalized if rule["enabled"]),
            "findings_count": len(enriched),
            "severity_counts": counts,
        },
        "findings": enriched,
        "disclaimer": DISCLAIMER,
    }


def evidence(report, topology, registry, history):
    """Sélection de pièces pour la revue. Aucun verdict de conformité.

    Le registre évolue entre deux versions de politique. Ne pas inscrire cette
    synthèse dans le cache des règles, ni exposer les adresses de gestion.
    """
    registered = {item["id"] for item in (registry or []) if not item["archived"]}
    modeled = set(topology["devices"])
    reviewed = [
        v for v in history if v["base"] and v["status"] in ("accepted", "rejected")
    ]
    checks = [
        (
            "AC-4",
            "Flux autorisés",
            "Vérifier sur les équipements les chemins, les traductions et les exceptions approuvées.",
        ),
        (
            "AC-6",
            "Moindre privilège",
            "Comparer chaque accès aux besoins métier et à la durée approuvée.",
        ),
        (
            "AU-2",
            "Événements journalisés",
            "Établir la liste des événements exigés et vérifier la configuration effective.",
        ),
        (
            "AU-12",
            "Production des journaux",
            "Retrouver les événements dans le collecteur et vérifier leur horodatage.",
        ),
        (
            "CM-6",
            "Paramètres de configuration",
            "Comparer au référentiel approuvé et documenter les exceptions.",
        ),
    ]
    rows = []
    for control, title, action in checks:
        count = sum(
            control in _CODE_CONTROLS.get(item["code"], ())
            for item in report["findings"]
        )
        rows.append(
            {
                "control": control,
                "title": title,
                "evidence": f"{count} constat(s) associé(s) sur {report['summary']['rule_count']} règle(s)",
                "verify": action,
            }
        )
    rows.extend(
        [
            {
                "control": "CM-3",
                "title": "Changements",
                "evidence": f"{len(reviewed)} décision(s) enregistrée(s) sur les versions locales",
                "verify": "Rapprocher tickets, approbations et configurations réellement déployées.",
            },
            {
                "control": "CM-8",
                "title": "Inventaire",
                "evidence": f"{len(registered)} fiche(s) active(s), {len(modeled - registered)} équipement(s) modélisé(s) sans fiche active"
                if registry is not None
                else "Registre absent de la démonstration",
                "verify": "Réconcilier l'inventaire avec le parc réel, ses responsables et ses versions.",
            },
        ]
    )
    return {
        "scope": "NIST SP 800-53 Rev. 5 · sélection pour revue FISMA à impact élevé",
        "source": _NIST_URL,
        "baseline": "https://csrc.nist.gov/pubs/sp/800/53/b/upd1/final",
        "assessment": "https://csrc.nist.gov/pubs/sp/800/53/a/r5/final",
        "controls": rows,
    }
