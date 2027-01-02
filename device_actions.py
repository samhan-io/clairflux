# SPDX-License-Identifier: GPL-3.0-only
"""Opérations manuelles sur une fiche approuvée. Aucun secret dans le registre."""

from contextlib import closing
from time import monotonic

import app
import collect
import connectors
import device_drivers
import device_errors
import device_schedule
import identity
import tls_settings

KINDS = {
    "fortinet-fortigate": "fortigate",
    "palo-alto-panos": "panos",
    "stormshield-sns": "stormshield",
    "f5-bigip-ltm": "bigip",
}


class InvalidAction(ValueError):
    """Diagnostic local sans donnée reçue de l'équipement."""


def _check(db, data, user, session):
    if (
        identity.session(db, session) != (user, "admin")
        or not db.execute("SELECT 1 FROM instance WHERE mode='server'").fetchone()
    ):
        raise PermissionError
    try:
        card = collect._registered_equipment(db, data["id"], data["revision"])
    except ValueError:
        raise InvalidAction(
            "Fiche absente, archivée ou modifiée. Rouvrez les équipements."
        ) from None
    if type(data["base"]) is not int or data["base"] != app.fetch(db)[1]:
        raise InvalidAction("La politique active a changé. Actualisez la page.")
    kind = KINDS.get(card["technology"])
    if not kind:
        raise InvalidAction("Connecteur API non disponible pour cette technologie.")
    host = card["host"]
    origin = (
        "https://" + (f"[{host}]" if ":" in host else host) + ":" + str(card["port"])
    )
    if data.get("origin") != origin:
        raise InvalidAction("L’origine HTTPS ne correspond plus à la fiche.")
    return card, kind, origin


def _options(card, kind, data, test):
    if not isinstance(data.get("options"), dict):
        raise InvalidAction("Options de collecte invalides.")
    options = data["options"].copy()
    context = card["context"]
    if context:
        if kind == "fortigate":
            options.setdefault("vdom", context)
        if kind == "panos":
            options.setdefault("vsys", context)
        if kind == "bigip" and test and context.isdecimal() and len(context) <= 5:
            options.setdefault("route_domain", int(context))
        try:
            collect.check_context(kind, context, options)
        except ValueError:
            raise InvalidAction(
                "Vérifiez le VDOM, le VSYS ou le Route Domain de la fiche."
            ) from None
    if (
        kind == "bigip"
        and not test
        and not options.get("virtuals")
        and "domains" not in options
    ):
        raise InvalidAction(
            "Indiquez au moins une VIP, par exemple /Common/web, ou déclarez les domaines de transit."
        )
    if "target" in options:
        raise InvalidAction(
            "Le relais Panorama ne fait pas partie de cette fiche PAN-OS."
        )
    return options


def _device(path, data, user, session, test):
    use_saved = data.get("use_saved", False)
    if type(use_saved) is not bool:
        raise InvalidAction("Choix des identifiants invalide.")
    with closing(app.connect(path)) as db:
        db.execute("BEGIN")
        card, kind, origin = _check(db, data, user, session)
        if use_saved:
            try:
                login, secret = device_schedule.credentials(
                    db, path, card, origin, kind, data.get("generation")
                )
            except ValueError:
                raise InvalidAction(
                    "Identifiants indisponibles. Rouvrez la fiche ou renouvelez le secret."
                ) from None
        else:
            secret = data.get("secret")
            login = data.get("username", "")
    device = card["id"]
    options = _options(card, kind, data, test)
    if (
        not isinstance(secret, str)
        or not 1 <= len(secret) <= 4096
        or not secret.isprintable()
    ):
        raise InvalidAction("Un secret API valide est requis.")
    if (
        not isinstance(login, str)
        or len(login) > 128
        or (kind == "stormshield" and not login.strip())
    ):
        raise InvalidAction("Vérifiez le nom du compte de lecture.")
    client = connectors.Client(origin, device, secret, username=login)
    if test:
        device_drivers.probe(client, kind, options)
        with closing(app.connect(path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            _check(db, data, user, session)
            if use_saved:
                device_schedule.credentials(
                    db, path, card, origin, kind, data["generation"]
                )
            identity.event(db, user, "device-test-ok", device)
        return ["Lecture authentifiée réussie. Aucun relevé enregistré.", origin]
    incoming = device_drivers.fetch(client, kind, options)
    # Une lecture vide ne doit jamais provoquer de retrait des règles existantes.
    if kind != "bigip" and not incoming:
        raise InvalidAction("Politique vide. Aucune proposition créée.")
    result = collect.submit_change(
        path,
        user,
        kind,
        device,
        incoming,
        ltm=kind == "bigip",
        domains=options.get("domains") if kind == "bigip" else None,
        vdom=options.get("vdom", "root") if kind == "fortigate" else None,
        pan_options=options if kind == "panos" else None,
        equipment_revision=card["revision"],
        admin_session=session,
        expected_base=data["base"],
        credential_generation=data["generation"] if use_saved else None,
    )
    count = (
        f"{len(incoming['virtuals'])} VIP traitée(s)"
        if kind == "bigip"
        else f"{len(incoming)} règle(s) normalisée(s)"
    )
    state = {
        "unchanged": "Aucun changement depuis la version",
        "pending": "Proposition identique déjà en attente",
        "created": "Proposition à examiner dans Changements",
    }[result["status"]]
    return [count, f"{state} · n° {result['id']}", "Politique active inchangée."]


def execute(path, route, data, user, role, session):
    """Les diagnostics distants passent par une liste fermée de messages."""
    if role != "admin":
        raise PermissionError
    start = monotonic()
    test = route in ("device_test", "tls_test")
    try:
        if route in ("tls_test", "tls_now"):
            details = tls_settings.manual(path, data, user, role, test)
        elif route in ("device_test", "device_collect"):
            details = _device(path, data, user, session, test)
        else:
            raise PermissionError
        result = {
            "ok": True,
            "stage": "Connexion" if test else "Collecte",
            "message": "Accès vérifié." if test else "Collecte terminée.",
            "details": details,
            "hint": "",
        }
    except PermissionError:
        raise
    except (InvalidAction, tls_settings.ManualError) as exc:
        result = {
            "ok": False,
            "stage": "Configuration",
            "message": str(exc),
            "hint": "",
            "details": [],
        }
    except Exception as exc:  # noqa: BLE001 - les réponses des équipements restent privées
        result = device_errors.diagnostic(exc)
    if not result["ok"] and isinstance(data.get("id"), str):
        with closing(app.connect(path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if identity.session(db, session) == (user, "admin") and any(
                r["id"] == data["id"] for r in app.equipment.list_all(db)
            ):
                identity.event(
                    db, user, route.replace("_", "-") + "-failed", data["id"]
                )
    result["details"].append(f"Durée · {round((monotonic() - start) * 1000)} ms")
    return result
