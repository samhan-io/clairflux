# SPDX-License-Identifier: GPL-3.0-only
"""Collectes BIG-IP approuvées par un administrateur pour une fiche précise."""

import hashlib
import time
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import equipment
import identity
import tls_events
from vendors import check


class ManualError(ValueError):
    """Un diagnostic local dont le message peut être retourné à l'interface."""


def init(db):
    # Une seule lecture par appareil. La génération empêche de reprendre
    # une réussite de l'ancienne source après reconfiguration.
    db.execute("""CREATE TABLE IF NOT EXISTS tls_job_success (
        device TEXT PRIMARY KEY, generation INTEGER, stamp INTEGER, lines INTEGER)""")
    db.execute("""CREATE TABLE IF NOT EXISTS tls_jobs (
        device TEXT PRIMARY KEY, generation INTEGER, enabled INTEGER, due INTEGER,
        status TEXT, last_run INTEGER, interval INTEGER, mode TEXT, hostname TEXT,
        timezone TEXT, revision INTEGER, base INTEGER, origin TEXT, sealed TEXT,
        actor TEXT)""")


def _target(db, device):
    import app

    card = next((x for x in equipment.list_all(db) if x["id"] == device), None)
    check(
        card
        and not card["archived"]
        and card["technology"] == "f5-bigip-ltm"
        and card["transport"] == "api",
        "Fiche API BIG-IP active requise.",
    )
    host = card["host"]
    origin = (
        "https://" + (f"[{host}]" if ":" in host else host) + ":" + str(card["port"])
    )
    rules, base = app.fetch(db)
    profile = app.topology_for(db, base, rules)["profiles"].get(device, {})
    ready = profile.get("technology") == "f5-bigip-ltm" and card["context"] in (
        "",
        str(profile.get("route_domain", 0)),
    )
    return card, origin, base, ready


def _job(db, device):
    cur = db.execute("SELECT * FROM tls_jobs WHERE device=?", (device,))
    row = cur.fetchone()
    return dict(zip([x[0] for x in cur.description], row, strict=True)) if row else {}


def _file(path, device):
    return Path(path).resolve().parent / (
        "bigip-" + hashlib.sha256(device.encode()).hexdigest()[:24] + ".log"
    )


def _tz(name):
    check(isinstance(name, str) and 0 < len(name) <= 128, "Fuseau invalide.")
    try:
        return UTC if name == "UTC" else ZoneInfo(name)
    except ValueError, ZoneInfoNotFoundError, OSError:
        raise ValueError("Fuseau indisponible sur ce serveur.") from None


def configure(db, data, user, role, save):
    """Les champs secrets ne sont jamais exposés, même lors d'une erreur."""
    import tls_vault
    import tls_watch

    if (
        role != "admin"
        or not db.execute("SELECT 1 FROM instance WHERE mode='server'").fetchone()
    ):
        raise PermissionError
    path = Path(db.execute("PRAGMA database_list").fetchone()[2])
    device = data["id"]
    card, origin, base, ready = _target(db, device)
    job = _job(db, device)
    rev = card["revision"]
    same = job.get("revision") == rev and job.get("origin") == origin
    generation = job.get("generation", 0)
    sealed = job.get("sealed", "") if same else ""
    if save:
        check(
            all(
                type(data[k]) is int and data[k] == v
                for k, v in (
                    ("revision", rev),
                    ("base", base),
                    ("generation", generation),
                )
            ),
            "Configuration modifiée. Actualisez la fiche.",
        )
        enabled, mode, interval, hostname, zone, token = (
            data[k]
            for k in ("enabled", "mode", "interval", "hostname", "timezone", "token")
        )
        check(
            type(enabled) is bool
            and mode in ("api", "syslog")
            and type(interval) is int
            and 5 <= interval <= 3600,
            "Paramètres de collecte invalides.",
        )
        check(
            isinstance(hostname, str)
            and (not enabled and not hostname or tls_watch._HOST.fullmatch(hostname))
            and isinstance(token, str),
            "Nom de journal ou jeton invalide.",
        )
        if enabled:
            check(
                ready,
                "Validez d’abord le profil BIG-IP et son Route Domain dans la politique active.",
            )
            _tz(zone)
        else:
            zone = "UTC" if not isinstance(zone, str) or len(zone) > 128 else zone
        if mode == "syslog" or not enabled:
            sealed = ""
        elif token:
            sealed = tls_vault.seal(path, device, origin, token)
        else:
            check(sealed, "Saisissez un jeton de lecture pour cette fiche.")
            tls_vault.unseal(path, device, origin, sealed)
        db.execute(
            """INSERT OR REPLACE INTO tls_jobs
            (device,generation,enabled,due,status,last_run,interval,mode,hostname,timezone,revision,base,origin,sealed,actor)
            VALUES(?,?,?,0,'pending',NULL,?,?,?,?,?,?,?,?,?)""",
            (
                device,
                generation + 1,
                enabled,
                interval,
                mode,
                hostname,
                zone,
                rev,
                base,
                origin,
                sealed,
                user,
            ),
        )
        identity.event(
            db, user, "tls-config-save" if enabled else "tls-config-stop", device
        )
        return configure(db, {"id": device}, user, role, False)
    enabled = bool(job.get("enabled"))
    status = {
        "ok": "Lecture réussie",
        "error": "Échec de lecture · vérifier la source, les droits et la confiance TLS",
        "running": "Lecture en cours",
        "pending": "En attente",
    }.get(job.get("status"), "Désactivée")
    if not enabled:
        status = (
            "Désactivée · fiche modifiée, nouvelle validation requise"
            if job.get("status") == "changed"
            else "Désactivée"
        )
    elif not same or job["base"] != base or not ready:
        status = "Suspendue · vérifier puis enregistrer à nouveau"
    last = job.get("last_run")
    success = (
        db.execute(
            "SELECT stamp,lines FROM tls_job_success WHERE device=? AND generation=?",
            (device, generation),
        ).fetchone()
        if same and job.get("base") == base
        else None
    )
    age = int(datetime.now(UTC).timestamp()) - success[0] if success else None
    return {
        "last_success": datetime.fromtimestamp(success[0], UTC).isoformat()
        if success
        else "",
        "success_age_seconds": age if age is not None and age >= 0 else None,
        "success_lines": success[1] if success else None,
        "enabled": enabled,
        "mode": job.get("mode", "api"),
        "hostname": job.get(
            "hostname", card["host"].split(".")[0] if ":" not in card["host"] else ""
        ),
        "timezone": job.get("timezone", "UTC"),
        "interval": job.get("interval", 5),
        "status": status,
        "last_run": datetime.fromtimestamp(last, UTC).isoformat() if last else "",
        "has_token": bool(sealed),
        "filename": str(_file(path, device)),
        "base": base,
        "revision": rev,
        "generation": generation,
        "origin": origin,
    }


def _approved(db, device, generation):
    job = _job(db, device)
    check(
        job.get("enabled")
        and job["generation"] == generation
        and db.execute("SELECT 1 FROM instance WHERE mode='server'").fetchone()
        and db.execute(
            "SELECT 1 FROM accounts WHERE name=? AND role='admin'", (job["actor"],)
        ).fetchone(),
        "Collecte non autorisée.",
    )
    card, origin, base, ready = _target(db, device)
    check(
        ready
        and (origin, base, card["revision"])
        == (job["origin"], job["base"], job["revision"]),
        "Collecte suspendue.",
    )
    return job


def _manual_approved(db, data, user):
    if not db.execute(
        "SELECT 1 FROM accounts WHERE name=? AND role='admin'", (user,)
    ).fetchone():
        raise PermissionError
    try:
        job = _approved(db, data["id"], data["generation"])
    except ValueError:
        raise ManualError(
            "Collecte inactive ou suspendue. Vérifiez la fiche et ses réglages."
        ) from None
    if any(
        type(data[key]) is not int or data[key] != job[key]
        for key in ("base", "revision", "generation")
    ):
        raise ManualError("Fiche ou réglages modifiés. Actualisez le formulaire.")
    return job


def manual(path, data, user, role, test):
    """Réserver la lecture dans le même calendrier que le collecteur automatique."""
    import app
    import tls_runner

    if role != "admin":
        raise PermissionError
    device, generation = data["id"], data["generation"]
    with closing(app.connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        job = _manual_approved(db, data, user)
        now = int(time.time())
        if job["status"] == "running" and job["due"] > now:
            raise ManualError("Lecture déjà en cours pour cet équipement.")
        lease = now + tls_runner.LEASE
        db.execute(
            "UPDATE tls_jobs SET status='running',due=? WHERE device=?",
            (lease, device),
        )
    status = "error"
    try:
        result = run(path, device, generation, request=(data, user, lease), test=test)
        status = "ok"
        return result
    finally:
        # La mise à jour est conditionnée au même bail et aux mêmes réglages.
        with closing(app.connect(path)) as db, db:
            if test:
                status = job["status"] if job["status"] != "running" else "pending"
                due, last_run = job["due"], job["last_run"]
            else:
                last_run = int(time.time())
                due = last_run + job["interval"]
            db.execute(
                """UPDATE tls_jobs SET due=?,status=?,last_run=?
                   WHERE device=? AND generation=? AND enabled=1
                     AND status='running' AND due=?""",
                (due, status, last_run, device, generation, lease),
            )


def _read_approved(db, device, generation, request):
    if request is None:
        return _approved(db, device, generation)
    data, user, lease = request
    job = _manual_approved(db, data, user)
    if job["status"] != "running" or job["due"] != lease or lease <= time.time():
        raise ManualError("Réservation expirée. Relancez la lecture.")
    return job


def run(path, device, generation, *, request=None, test=False):
    """Ne pas conserver de verrou SQLite pendant les entrées-sorties."""
    import app
    import tls_vault
    import tls_watch

    with closing(app.connect(path)) as db:
        db.execute("BEGIN")
        job = _read_approved(db, device, generation, request)
    tz = _tz(job["timezone"])
    if job["mode"] == "api":
        token = tls_vault.unseal(path, device, job["origin"], job["sealed"])
        client = tls_watch.Client(job["origin"], device, token)
        lines = tls_watch.ltm_events.fetch(client)
    else:
        source = _file(path, device)
        if source.is_symlink():
            raise ManualError("Lien de journal interdit.")
        try:
            lines = tls_watch._file_lines(source)
        except FileNotFoundError:
            raise ManualError(
                "Le fichier syslog indiqué sur la fiche est absent."
            ) from None
        except PermissionError:
            raise ManualError(
                "Le serveur ne peut pas lire le fichier syslog."
            ) from None
        except ValueError:
            raise ManualError("Le journal doit être un fichier ordinaire.") from None
    selected = list(tls_watch._selected(lines, job["hostname"]))
    details = [
        "Journal LTM accessible via l’API iControl REST."
        if job["mode"] == "api"
        else "Fichier syslog accessible.",
        f"Lignes correspondant au nom d’hôte configuré · {len(selected)}.",
    ]
    with closing(app.connect(path)) as db, db:
        db.execute("BEGIN" if test else "BEGIN IMMEDIATE")
        _read_approved(db, device, generation, request)
        if test:
            return details
        count = tls_events.store(db, job["base"], device, job["revision"], selected, tz)
        # Mémoriser la réussite dans la même transaction que les événements.
        db.execute(
            "INSERT OR REPLACE INTO tls_job_success VALUES(?,?,unixepoch(),?)",
            (device, generation, len(selected)),
        )
        if count:
            identity.event(db, "system", "tls-events", device)
        if request is not None:
            identity.event(db, request[1], "tls-collect-now", device)
    return [*details, f"Événements ajoutés · {count}."]
