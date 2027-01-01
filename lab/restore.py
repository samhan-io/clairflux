# SPDX-License-Identifier: GPL-3.0-only
"""Exercice DB-01 sur un cluster PostgreSQL jetable, hors de toute instance existante."""

import os
import secrets
import socket
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import closing, contextmanager
from pathlib import Path
from unittest.mock import patch

import psycopg
from psycopg import sql
from psycopg.conninfo import make_conninfo

import app
import equipment
import equipment_pg
from test_equipment import CARD
from tools.check_registry import check


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def issue_certificate(root):
    """Renouveler ensemble la clé et le certificat de test pendant un arrêt."""
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=registry.test",
            "-addext",
            "subjectAltName=DNS:registry.test",
            "-keyout",
            "data/server.key",
            "-out",
            "data/server.crt",
        ],
        cwd=root,
        check=True,
        stderr=subprocess.DEVNULL,
    )
    (root / "data/server.key").chmod(0o600)


@contextmanager
def cluster(root):
    """Le socket privé sert à l'administration, TCP exige un mot de passe."""

    def run(*args):
        subprocess.run(args, cwd=root, check=True, stdout=subprocess.DEVNULL)

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = str(sock.getsockname()[1])
    run(
        "initdb",
        "-D",
        "data",
        "-U",
        "lab",
        "--auth-local=trust",
        "--auth-host=scram-sha-256",
        "--locale=C",
        "--encoding=UTF8",
        "--pwfile=password",
    )
    issue_certificate(root)
    with (root / "data/postgresql.conf").open("a") as out:
        out.write(
            f"\nlisten_addresses='127.0.0.1'\nport={port}\nunix_socket_directories='{root}'\nssl=on\n"
        )
    ctl = ("pg_ctl", "-D", "data", "-w")
    run(*ctl, "-l", "server.log", "start")
    try:

        @contextmanager
        def outage():
            """Tester un arrêt du serveur sur la même adresse, sans changer le DSN."""
            run(*ctl, "stop")
            try:
                yield
            finally:
                run(*ctl, "-l", "server.log", "start")

        yield {"host": str(root), "port": port, "user": "lab"}, outage
    finally:
        run(*ctl, "stop")
        log = (root / "server.log").read_text()
        # Ne jamais reproduire les commandes SQL ni leurs paramètres dans le rapport.
        require(
            "PANIC:" not in log and "ERROR:" not in log,
            "Erreur dans le journal PostgreSQL",
        )
        print(
            "PostgreSQL arrêté, journal contrôlé, échecs FATAL enregistrés :",
            log.count("FATAL:"),
        )


def unavailable(db):
    try:
        equipment.list_all(db)
    except equipment_pg.EquipmentUnavailable:
        return
    raise RuntimeError("Le registre devait être indisponible")


def exercise(root, admin, password, outage):
    source, backup = root / "instance.sqlite", root / "backup.sqlite"
    dump = root / "registry.dump"
    args = ["-h", admin["host"], "-p", admin["port"], "-U", "lab"]
    cfg = dict(
        admin,
        host="registry.test",
        hostaddr="127.0.0.1",
        dbname="postgres",
        sslrootcert=str(root / "data/server.crt"),
        password=password,
    )

    def select(**changes):
        os.environ["CLAIRFLUX_EQUIPMENT_DSN"] = make_conninfo(**(cfg | changes))

    select()
    with closing(app.connect(source)) as db:
        app.init(db, False)
        first = equipment.save(db, CARD, "ops")
        saved = equipment.save(db, dict(first, site="B"), "ops")
        history = equipment.history(db, saved["id"])
        with outage():
            unavailable(db)
        require(equipment.list_all(db) == [saved], "Échec de reprise après arrêt")
        # Le client ne doit pas faire confiance au nouveau certificat par défaut.
        previous = root / "previous.crt"
        previous.write_bytes((root / "data/server.crt").read_bytes())
        select(sslrootcert=str(previous))
        with outage():
            issue_certificate(root)
        unavailable(db)
        select()
        require(equipment.list_all(db) == [saved], "Échec de renouvellement TLS")
        select(host="wrong.test")
        unavailable(db)
        new = secrets.token_urlsafe(32)
        with psycopg.connect(**admin, dbname="postgres", autocommit=True) as conn:
            conn.execute(sql.SQL("ALTER ROLE lab PASSWORD {}").format(sql.Literal(new)))
            conn.execute("CREATE DATABASE restored")
        select()
        unavailable(db)
        cfg["password"] = new
        select()
        require(equipment.list_all(db) == [saved], "Échec de rotation")
        # Aucune écriture concurrente pendant les deux sauvegardes.
        with closing(sqlite3.connect(backup)) as dest:
            db.backup(dest)
        subprocess.run(["pg_dump", *args, "-Fc", "-f", dump, "postgres"], check=True)
        equipment.save(db, dict(saved, archived=True), "ops")
        require(
            bool(check(backup)["differences"]), "Décalage des sauvegardes non détecté"
        )
    subprocess.run(
        ["pg_restore", *args, "--exit-on-error", "-d", "restored", dump], check=True
    )
    select(dbname="restored")
    restored = root / "restored.sqlite"
    with closing(sqlite3.connect(backup)) as src, closing(app.connect(restored)) as db:
        src.backup(db)
        app.init(db, False)
        require(not check(restored)["differences"], "Journal divergent")
        require(equipment.history(db, saved["id"]) == history, "Historique divergent")
        require(equipment.list_all(db) == [saved], "Fiche divergente")
        require(
            db.execute("PRAGMA integrity_check").fetchone()[0] == "ok",
            "SQLite invalide",
        )
        equipment.save(db, dict(saved, site="C"), "ops")
        require(not check(restored)["differences"], "Échec de la reprise")
    print("OK TLS, rotation, décalage détecté, restauration et reprise")


def main():
    # Neutraliser les paramètres de connexion hérités, y compris les services libpq.
    clean = {
        k: v for k, v in os.environ.items() if not k.startswith(("PG", "CLAIRFLUX_"))
    }
    with (
        patch.dict(os.environ, clean, clear=True),
        tempfile.TemporaryDirectory(dir="/tmp") as tmp,
    ):
        root = Path(tmp)
        password = secrets.token_urlsafe(32)
        (root / "password").write_text(password + "\n")
        with cluster(root) as (admin, outage):
            # Le test de migration dispose de son propre schéma temporaire.
            subprocess.run(
                [sys.executable, "-B", "-m", "unittest", "-q", "test_equipment_pg"],
                env=dict(
                    os.environ,
                    CLAIRFLUX_TEST_EQUIPMENT_DSN=make_conninfo(
                        **admin, dbname="postgres"
                    ),
                ),
                check=True,
            )
            exercise(root, admin, password, outage)


if __name__ == "__main__":
    main()
