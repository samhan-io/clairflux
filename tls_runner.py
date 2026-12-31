# SPDX-License-Identifier: GPL-3.0-only
"""Ordonnancer les collectes TLS inscrites dans la base de l'instance."""

import logging
import sqlite3
import time
from contextlib import closing
from threading import Event, Thread

# Une échéance de réservation permet la reprise après un arrêt brutal.
LEASE = 300
logger = logging.getLogger(__name__)


def _claim(db, now):
    """Réserver le premier équipement arrivé à échéance, entre processus."""
    if not db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='tls_jobs'"
    ).fetchone():
        return None
    if not db.execute(
        "SELECT 1 FROM tls_jobs WHERE enabled=1 AND due<=? LIMIT 1", (now,)
    ).fetchone():
        return None
    with db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute(
            """SELECT device,generation FROM tls_jobs
               WHERE enabled=1 AND due<=? ORDER BY due,device LIMIT 1""",
            (now,),
        ).fetchone()
        if row:
            device, generation = row
            lease = now + LEASE
            db.execute(
                "UPDATE tls_jobs SET due=?,status='running' WHERE device=?",
                (lease, device),
            )
            return device, generation, lease
    return None


def tick(path, run):
    """Exécuter au plus une collecte arrivée à échéance."""
    from app import connect

    with closing(connect(path)) as db:
        claim = _claim(db, int(time.time()))
    if claim is None:
        return False
    device, generation, lease = claim
    try:
        # Aucune transaction SQLite ouverte pendant la requête distante.
        run(path, device, generation)
        status = "ok"
    except Exception:  # noqa: BLE001 - isolation des collectes par équipement
        # Les erreurs de la source peuvent contenir des données sensibles.
        status = "error"
    now = int(time.time())
    with closing(connect(path)) as db, db:
        db.execute(
            """UPDATE tls_jobs SET due=?+interval,status=?,last_run=?
               WHERE device=? AND generation=? AND enabled=1
                 AND status='running' AND due=?""",
            (now, status, now, device, generation, lease),
        )
    return True


def start(path):
    """Démarrer la boucle serveur et renvoyer le signal d'arrêt."""
    from tls_settings import run

    stop = Event()

    def loop():
        db_error = False
        while not stop.is_set():
            try:
                worked = tick(path, run)
            except sqlite3.Error:
                if not db_error:
                    logger.warning("Ordonnanceur TLS temporairement indisponible.")
                db_error = True
                stop.wait(5)
                continue
            db_error = False
            if not worked:
                stop.wait(1)

    Thread(target=loop, name="clairflux-tls", daemon=True).start()
    return stop
