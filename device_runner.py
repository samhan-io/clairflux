# SPDX-License-Identifier: GPL-3.0-only
"""Ordonnancer les collectes de configuration et de routage par équipement."""

import logging
import sqlite3
import time
from contextlib import closing
from threading import Event, Thread

import device_errors

LEASE = 300
RUNNING = "Collecte en cours"
logger = logging.getLogger(__name__)


def init(db):
    """Séparer le bail de la configuration, qui reste modifiable pendant la lecture."""
    db.execute("""CREATE TABLE IF NOT EXISTS device_leases (
        device TEXT PRIMARY KEY, expires INTEGER NOT NULL
    )""")


_DUE_JOB = """SELECT j.device,j.scope,j.generation FROM device_jobs j
    WHERE j.enabled=1 AND j.due<=?
    AND NOT EXISTS (
        SELECT 1 FROM device_leases l WHERE l.device=j.device AND l.expires>?
    )
    ORDER BY j.due,j.device,j.scope LIMIT 1"""


def _claim(db, now):
    """Réserver la lecture échue la plus ancienne avec un bail par équipement."""
    if not db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='device_jobs'"
    ).fetchone():
        return None
    if not db.execute(_DUE_JOB, (now, now)).fetchone():
        return None

    with db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute(_DUE_JOB, (now, now)).fetchone()
        if row is None:
            return None
        device, scope, generation = row
        lease = now + LEASE
        db.execute("INSERT OR REPLACE INTO device_leases VALUES(?,?)", (device, lease))
        db.execute(
            "UPDATE device_jobs SET due=?,status=? WHERE device=? AND scope=?",
            (lease, RUNNING, device, scope),
        )
        return device, scope, generation, lease


def _finish(db, claim, status, now):
    device, scope, generation, lease = claim
    with db:
        db.execute("BEGIN IMMEDIATE")
        released = db.execute(
            "DELETE FROM device_leases WHERE device=? AND expires=?", (device, lease)
        )
        if released.rowcount:
            db.execute(
                """UPDATE device_jobs SET due=?+60*minutes,status=?,last_run=?
                   WHERE device=? AND scope=? AND generation=? AND enabled=1
                     AND status=? AND due=?""",
                (now, status, now, device, scope, generation, RUNNING, lease),
            )


def tick(path, run):
    """Exécuter une tâche échue sans garder la base ouverte pendant la requête."""
    from app import connect

    with closing(connect(path)) as db:
        claim = _claim(db, int(time.time()))
    if claim is None:
        return False

    device, scope, generation, lease = claim
    try:
        # Le collecteur revalide le bail et la fiche avant d'enregistrer un résultat.
        status = run(path, device, scope, generation, lease)
    except Exception as exc:  # noqa: BLE001 - les autres équipements continuent
        diagnostic = device_errors.diagnostic(exc)
        status = "Échec · " + diagnostic["message"]
    with closing(connect(path)) as db:
        _finish(db, claim, status, int(time.time()))
    return True


def start(path):
    """Démarrer la boucle du serveur et renvoyer son signal d'arrêt."""
    from device_schedule import run

    stop = Event()

    def loop():
        db_error = False
        while not stop.is_set():
            try:
                worked = tick(path, run)
            except sqlite3.Error:
                if not db_error:
                    logger.warning(
                        "Ordonnanceur des collectes temporairement indisponible."
                    )
                db_error = True
                stop.wait(5)
                continue
            db_error = False
            if not worked:
                stop.wait(1)

    Thread(target=loop, name="clairflux-device-collect", daemon=True).start()
    return stop
