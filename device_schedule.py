# SPDX-License-Identifier: GPL-3.0-only
"""Planifications API liées à une révision du registre et à leur administrateur."""

import json
import time
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

import connectors
import device_runner
import device_vault
import equipment
import identity
from vendors import check

SCOPES = ("config", "routes")


def init(db):
    device_runner.init(db)
    db.execute("""CREATE TABLE IF NOT EXISTS device_plans(
        device TEXT PRIMARY KEY, generation INTEGER NOT NULL, revision INTEGER NOT NULL,
        origin TEXT NOT NULL, kind TEXT NOT NULL, sealed TEXT NOT NULL,
        actor TEXT NOT NULL, account_generation INTEGER NOT NULL, options TEXT NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS device_jobs(
        device TEXT, scope TEXT, generation INTEGER NOT NULL, enabled INTEGER NOT NULL,
        minutes INTEGER NOT NULL, due INTEGER NOT NULL, status TEXT NOT NULL, last_run INTEGER,
        PRIMARY KEY(device,scope))""")
    db.execute("CREATE INDEX IF NOT EXISTS scheduled_reads ON device_jobs(enabled,due)")


def invalidate(db, device):
    """Révoquer la délégation sans réutiliser un ancien numéro de génération."""
    db.execute(
        "UPDATE device_plans SET generation=generation+1,sealed='',options='{}' WHERE device=?",
        (device,),
    )
    db.execute("DELETE FROM device_jobs WHERE device=?", (device,))


def _admin(db, user):
    row = db.execute(
        """SELECT coalesce(g.generation,0) FROM accounts a
        LEFT JOIN account_generations g ON g.name=a.name
        WHERE a.name=? AND a.role='admin' AND EXISTS (SELECT 1 FROM instance WHERE mode='server')""",
        (user,),
    ).fetchone()
    if not row:
        raise PermissionError
    return row[0]


def _target(db, device):
    from device_actions import KINDS

    card = next((x for x in equipment.list_all(db) if x["id"] == device), None)
    check(
        card
        and not card["archived"]
        and card["transport"] == "api"
        and card["technology"] in KINDS,
        "Fiche API active compatible requise.",
    )
    host = card["host"]
    origin = (
        "https://" + (f"[{host}]" if ":" in host else host) + ":" + str(card["port"])
    )
    return card, KINDS[card["technology"]], origin


def _plan(db, device):
    cur = db.execute("SELECT * FROM device_plans WHERE device=?", (device,))
    row = cur.fetchone()
    return dict(zip([x[0] for x in cur.description], row, strict=True)) if row else {}


def _stamp(value):
    return datetime.fromtimestamp(value, UTC).isoformat() if value else ""


def _job(db, device, scope, options, valid):
    row = db.execute(
        "SELECT enabled,minutes,status,last_run,due FROM device_jobs WHERE device=? AND scope=?",
        (device, scope),
    ).fetchone()
    enabled, minutes, status, last, due = row or (
        0,
        60 if scope == "config" else 15,
        "Désactivée",
        None,
        None,
    )
    if enabled and not valid:
        status = "Suspendue · nouvelle validation requise"
    return {
        "enabled": bool(enabled),
        "minutes": minutes,
        "options": options.get(scope, {}),
        "status": status,
        "last_run": _stamp(last),
        "next_run": _stamp(due)
        if enabled and valid and status != device_runner.RUNNING
        else "",
    }


def _options(kind, scope, opts, card):
    import device_reads

    check(
        isinstance(opts, dict) and len(json.dumps(opts)) <= 65536,
        "Options invalides ou trop volumineuses.",
    )
    return device_reads.validate(kind, scope, opts, card["context"], device=card["id"])


def configure(db, data, user, role, save):
    """Ne restituer ni le compte distant ni le secret, même au propriétaire."""
    if role != "admin":
        raise PermissionError
    account = _admin(db, user)
    device = data["id"]
    card, kind, origin = _target(db, device)
    revision = card["revision"]
    plan = _plan(db, device)
    current = plan.get("generation", 0)
    same = plan and (plan["origin"], plan["kind"], plan["revision"]) == (
        origin,
        kind,
        revision,
    )
    sealed = plan["sealed"] if same else ""
    if not save:
        valid = bool(sealed)
        if valid:
            try:
                valid = _admin(db, plan["actor"]) == plan["account_generation"]
            except PermissionError:
                valid = False
        options = json.loads(plan["options"]) if same else {}
        return {
            "id": device,
            "revision": revision,
            "generation": current,
            "origin": origin,
            "has_secret": bool(sealed),
            **{s: _job(db, device, s, options, valid) for s in SCOPES},
        }
    check(
        type(data["revision"]) is int
        and revision == data["revision"]
        and type(data["generation"]) is int
        and current == data["generation"]
        and origin == data["origin"],
        "Fiche ou réglages modifiés. Rouvrez la planification.",
    )
    clear = data.get("clear", False)
    check(type(clear) is bool, "Effacement invalide.")
    if clear:
        invalidate(db, device)
        identity.event(db, user, "device-secret-clear", device)
        return configure(db, data, user, role, False)
    options = {}
    previous = json.loads(plan["options"]) if same else {}
    retain = (
        same
        and not data.get("secret")
        and plan["actor"] == user
        and plan["account_generation"] == account
    )
    jobs = []
    now = int(time.time())
    for scope in SCOPES:
        job = data[scope]
        enabled, minutes = job["enabled"], job["minutes"]
        check(
            type(enabled) is bool and type(minutes) is int and 5 <= minutes <= 10080,
            "Intervalle de 5 à 10 080 minutes requis.",
        )
        if enabled:
            options[scope] = _options(kind, scope, job["options"], card)
        elif scope in previous:
            # Une pause conserve les options déjà validées.
            options[scope] = previous[scope]
        # Modifier le routage ne doit pas avancer la prochaine lecture des règles.
        prior = None
        if retain and enabled and previous.get(scope) == options[scope]:
            prior = db.execute(
                """SELECT due,status,last_run FROM device_jobs WHERE device=? AND scope=?
                  AND enabled=1 AND minutes=? AND status<>?""",
                (device, scope, minutes, device_runner.RUNNING),
            ).fetchone()
        timing = (
            tuple(prior)
            if prior
            else (now, "En attente" if enabled else "Désactivée", None)
        )
        jobs.append((device, scope, current + 1, enabled, minutes, *timing))
    path = Path(db.execute("PRAGMA database_list").fetchone()[2])
    username, secret = data.get("username", ""), data.get("secret", "")
    if username or secret:
        sealed = device_vault.seal(
            path, device, origin, revision, kind, username, secret
        )
    else:
        check(sealed, "Saisissez les identifiants de lecture.")
        if any(data[s]["enabled"] for s in SCOPES):
            device_vault.unseal(path, device, origin, revision, kind, sealed)
    db.execute(
        "INSERT OR REPLACE INTO device_plans VALUES(?,?,?,?,?,?,?,?,?)",
        (
            device,
            current + 1,
            revision,
            origin,
            kind,
            sealed,
            user,
            account,
            json.dumps(options),
        ),
    )
    db.executemany("INSERT OR REPLACE INTO device_jobs VALUES(?,?,?,?,?,?,?,?)", jobs)
    identity.event(db, user, "device-schedule-save", device)
    return configure(db, data, user, role, False)


def credentials(db, path, card, origin, kind, generation):
    plan = _plan(db, card["id"])
    check(
        type(generation) is int
        and plan.get("generation") == generation
        and plan.get("sealed")
        and plan["revision"] == card["revision"]
        and plan["origin"] == origin
        and plan["kind"] == kind,
        "Identifiants absents ou fiche modifiée.",
    )
    return device_vault.unseal(
        path, card["id"], origin, card["revision"], kind, plan["sealed"]
    )


def approved(db, device, scope, generation, lease):
    """Revalider aussi à l'écriture pour écarter un retour devenu obsolète."""
    row = db.execute(
        """SELECT 1 FROM device_jobs j JOIN device_leases l ON l.device=j.device
        WHERE j.device=? AND j.scope=? AND j.enabled=1 AND j.generation=?
        AND j.status=? AND j.due=? AND l.expires=? AND l.expires>unixepoch()""",
        (device, scope, generation, device_runner.RUNNING, lease, lease),
    ).fetchone()
    plan = _plan(db, device)
    if (
        not row
        or plan.get("generation") != generation
        or not plan["sealed"]
        or _admin(db, plan["actor"]) != plan["account_generation"]
    ):
        raise PermissionError
    card, kind, origin = _target(db, device)
    if (card["revision"], kind, origin) != (
        plan["revision"],
        plan["kind"],
        plan["origin"],
    ):
        raise PermissionError
    return plan, card


def run(path, device, scope, generation, lease):
    import app
    import collect
    import device_reads

    claim = (scope, generation, lease)
    with closing(app.connect(path)) as db:
        db.execute("BEGIN")
        plan, card = approved(db, device, *claim)
        kind, origin = plan["kind"], plan["origin"]
        options = _options(kind, scope, json.loads(plan["options"])[scope], card)
        username, secret = credentials(db, path, card, origin, kind, generation)
        base = app.fetch(db)[1]
    client = connectors.Client(origin, device, secret, username=username)
    incoming, kwargs = device_reads.read(client, kind, scope, options)
    result = collect.submit_change(
        path,
        plan["actor"],
        kind,
        device,
        incoming,
        scheduled=claim,
        expected_base=base,
        equipment_revision=card["revision"],
        **kwargs,
    )
    label = {
        "created": "Proposition créée",
        "pending": "Déjà en attente",
        "unchanged": "Inchangée · version",
    }[result["status"]]
    return f"{label} n° {result['id']}"
