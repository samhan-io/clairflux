# SPDX-License-Identifier: GPL-3.0-only
"""Registre PostgreSQL. Chaque révision est une ligne, la plus récente fait foi."""

import argparse
import json
import os
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path
from uuid import uuid4

import identity


class EquipmentUnavailable(ValueError):
    """Ne pas divulguer d'identifiants ou d'erreurs du serveur distant."""


def marker(db):
    if not db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='registry_binding'"
    ).fetchone():
        return None
    row = db.execute("SELECT registry FROM registry_binding").fetchone()
    return row[0] if row else None


def external(db):
    bound = marker(db)
    if bool(bound) != ("CLAIRFLUX_EQUIPMENT_DSN" in os.environ):
        raise EquipmentUnavailable(
            "Liaison PostgreSQL absente ou configuration incohérente."
        )
    return bound


@contextmanager
def connection():
    try:
        import psycopg
        from psycopg.conninfo import conninfo_to_dict

        dsn = os.environ["CLAIRFLUX_EQUIPMENT_DSN"]
        cfg = conninfo_to_dict(dsn)
        # Exiger un hôte explicite. Hors socket Unix local, valider chaîne et nom.
        host = cfg.get("host", "")
        if not host or not cfg.get("dbname") or "," in host or cfg.get("service"):
            raise ValueError
        if not host.startswith("/"):
            cfg.update(sslmode="verify-full", gssencmode="disable")
        elif cfg.get("hostaddr") or os.getenv("PGHOSTADDR"):
            raise ValueError
        cfg.update(
            connect_timeout=5,
            options="-c search_path=pg_catalog -c statement_timeout=10000 -c lock_timeout=5000",
        )
        conn = psycopg.connect(**cfg)
    except ImportError, ValueError, KeyError, OSError:
        raise EquipmentUnavailable("Configuration PostgreSQL indisponible.") from None
    except psycopg.Error:
        raise EquipmentUnavailable("Connexion PostgreSQL indisponible.") from None
    try:
        with conn:
            yield conn
    except psycopg.Error:
        raise EquipmentUnavailable("Transaction PostgreSQL indisponible.") from None


def _table(registry):
    from psycopg import sql

    return sql.Identifier("cf_registry_" + registry, "revisions")


def bind(db, migrate=False):
    """Créer le schéma sous verrou SQLite, ou contrôler la liaison existante."""
    import equipment

    if marker(db):
        if migrate:
            raise ValueError("Registre déjà lié.")
        with connection() as conn:
            from psycopg import sql

            conn.execute(
                sql.SQL("SELECT 1 FROM {} LIMIT 1").format(_table(external(db)))
            )
        return
    if "CLAIRFLUX_EQUIPMENT_DSN" not in os.environ:
        if migrate:
            raise EquipmentUnavailable("DSN PostgreSQL requis.")
        return
    records = equipment.local_list(db)
    if records and not migrate:
        raise EquipmentUnavailable(
            "Registre SQLite existant. Migration explicite requise."
        )
    registry = uuid4().hex
    with connection() as conn:
        from psycopg import sql

        schema = sql.Identifier("cf_registry_" + registry)
        table = _table(registry)
        conn.execute(sql.SQL("CREATE SCHEMA {}").format(schema))
        conn.execute(
            sql.SQL("""CREATE TABLE {} (
          folded text NOT NULL, revision bigint NOT NULL, snapshot jsonb NOT NULL,
          changed_by text NOT NULL, changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
          PRIMARY KEY(folded,revision))""").format(table)
        )
        for card in records:
            versions = equipment.local_history(db, card["id"])
            if (
                len(versions) != card["revision"]
                or not versions
                or any(versions[0][key] != value for key, value in card.items())
            ):
                raise ValueError("Historique SQLite incomplet ou incohérent.")
            for row in reversed(versions):
                actor = row.pop("changed_by")
                stamp = row.pop("changed_at")
                conn.execute(
                    sql.SQL("INSERT INTO {} VALUES(%s,%s,%s,%s,%s)").format(table),
                    (
                        equipment.fold(row["id"]),
                        row["revision"],
                        json.dumps(row),
                        actor,
                        stamp,
                    ),
                )
        db.execute("CREATE TABLE registry_binding(registry TEXT PRIMARY KEY NOT NULL)")
        db.execute("INSERT INTO registry_binding VALUES(?)", (registry,))
        identity.event(db, "console", "equipment-postgresql-bind", registry)


def latest(db, device=None):
    """Un historique par identifiant ou la dernière révision de chaque appareil."""
    registry = external(db)
    with connection() as conn:
        from psycopg import sql

        table = _table(registry)
        if device is None:
            rows = conn.execute(
                sql.SQL(
                    "SELECT DISTINCT ON(folded) snapshot,changed_at,changed_by FROM {} ORDER BY folded,revision DESC"
                ).format(table)
            )
        else:
            rows = conn.execute(
                sql.SQL(
                    "SELECT snapshot,changed_at,changed_by FROM {} WHERE snapshot->>'id'=%s ORDER BY revision DESC"
                ).format(table),
                (device,),
            )
        return [
            dict(row, changed_at=stamp.isoformat(), changed_by=actor)
            for row, stamp, actor in rows
        ]


def append(db, item, user, key):
    with connection() as conn:
        from psycopg import sql

        table = _table(external(db))
        conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (key,))
        prev = conn.execute(
            sql.SQL(
                "SELECT snapshot FROM {} WHERE folded=%s ORDER BY revision DESC LIMIT 1"
            ).format(table),
            (key,),
        ).fetchone()
        old = prev[0] if prev else None
        if (old and old["id"] != item["id"]) or item["revision"] != (
            old["revision"] if old else 0
        ):
            raise ValueError("Identifiant déjà utilisé ou révision obsolète.")
        item["revision"] += 1
        conn.execute(
            sql.SQL(
                "INSERT INTO {}(folded,revision,snapshot,changed_by) VALUES(%s,%s,%s,%s)"
            ).format(table),
            (key, item["revision"], json.dumps(item), user),
        )
        action = "equipment-update" if old else "equipment-create"
        if old and item["archived"] != old["archived"]:
            action = "equipment-archive" if item["archived"] else "equipment-restore"
        identity.event(db, user, action, item["id"])
    return item


def migrate(path):
    uri = Path(path).resolve(strict=True).as_uri() + "?mode=rw"
    with closing(sqlite3.connect(uri, uri=True)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        if not db.execute("SELECT 1 FROM instance WHERE mode='server'").fetchone():
            raise ValueError("Base serveur requise.")
        bind(db, True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--migrate-from-sqlite", required=True)
    migrate(parser.parse_args().migrate_from_sqlite)
