# SPDX-License-Identifier: GPL-3.0-only
"""Remplacer le relevé de sessions et de groupes HA de la version active."""

import argparse
import json
import os
import sqlite3
from contextlib import closing
from http.client import HTTPException
from pathlib import Path

import connectors
import identity
import routing
import stateful
from connectors import sessions
from vendors import unique

LIMIT = 2_000_000


def _json_file(path):
    with open(path, "rb") as stream:
        payload = stream.read(LIMIT + 1)
    if len(payload) > LIMIT:
        raise ValueError("Relevé JSON trop volumineux.")
    return json.loads(payload.decode("utf-8-sig"), object_pairs_hook=unique)


def read(db, version):
    """Lire le relevé validé, sans créer de table dans une transaction de lecture."""
    if not db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='ha_snapshots'"
    ).fetchone():
        return None
    row = db.execute(
        "SELECT payload FROM ha_snapshots WHERE version=?", (version,)
    ).fetchone()
    return json.loads(row[0]) if row else None


def _connect(path, mode):
    uri = Path(path).resolve(strict=True).as_uri() + f"?mode={mode}"
    return sqlite3.connect(uri, uri=True, timeout=8)


def _active(db, actor, base):
    if not (
        actor.startswith("svc-")
        and db.execute("SELECT 1 FROM instance WHERE mode='server'").fetchone()
        and db.execute(
            """SELECT 1 FROM accounts
               WHERE name=? AND role='editor' AND provider='local'""",
            (actor,),
        ).fetchone()
    ):
        raise PermissionError("Compte de collecte local éditeur requis.")
    active = db.execute(
        """SELECT id, rules, topology FROM versions
           WHERE status='accepted' ORDER BY id DESC LIMIT 1"""
    ).fetchone()
    if not active or type(base) is not int or active[0] != base:
        raise ValueError("Version active obsolète ou invalide.")
    return routing.normalize(json.loads(active[2] or "{}"), json.loads(active[1]))


def replace(database, account, base, raw):
    """Enregistrer le relevé entier et son audit dans la même transaction."""
    actor = identity.username(account)
    with closing(_connect(database, "rw")) as db, db:
        db.execute("BEGIN IMMEDIATE")
        topology = _active(db, actor, base)
        snapshot = stateful.normalize(raw, topology["devices"])
        payload = json.dumps(snapshot, ensure_ascii=False, separators=(",", ":"))
        if len(payload.encode("utf-8")) > LIMIT:
            raise ValueError("Relevé normalisé trop volumineux.")
        db.execute("""CREATE TABLE IF NOT EXISTS ha_snapshots (
            version INTEGER PRIMARY KEY,
            payload TEXT NOT NULL
        )""")
        db.execute(
            """INSERT INTO ha_snapshots(version,payload) VALUES(?,?)
               ON CONFLICT(version) DO UPDATE SET payload=excluded.payload""",
            (base, payload),
        )
        identity.event(db, actor, "ha-snapshot-replace", base)
    return {
        "version": base,
        "clusters": len(snapshot["clusters"]),
        "observations": len(snapshot["observations"]),
    }


def collect_api(
    database, account, base, raw, *, origin, device, kind, options, ca_file
):
    """Collecter sans verrou d'écriture, puis revalider compte et version."""
    actor = identity.username(account)
    with closing(_connect(database, "ro")) as db, db:
        db.execute("BEGIN")
        topology = _active(db, actor, base)
        snapshot = stateful.normalize(raw, topology["devices"])
    if kind not in sessions.DRIVERS or device not in topology["devices"]:
        raise ValueError("Collecteur ou équipement absent.")
    if not isinstance(options, dict):
        raise ValueError("Options de collecte invalides.")
    scope, default, technology = {
        "fortigate": ("vdom", "root", "fortinet-fortigate"),
        "panos": ("vsys", "vsys1", "palo-alto-panos"),
        "bigip": ("route_domain", 0, "f5-bigip-ltm"),
        "sns": (None, None, "stormshield-sns"),
    }[kind]
    profile = topology["profiles"].get(device, {})
    if profile.get("technology", technology) != technology or (
        scope in profile and options.get(scope, default) != profile[scope]
    ):
        raise ValueError("Collecteur ou contexte incompatible avec le profil.")
    client = connectors.Client(
        origin, device, os.environ.get("CLAIRFLUX_API_SECRET"), ca_file=ca_file
    )
    snapshot["observations"].extend(sessions.fetch(client, kind, options))
    return replace(database, actor, base, snapshot)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--account", required=True)
    parser.add_argument("--base", required=True, type=int)
    parser.add_argument("--file", type=Path)
    parser.add_argument("--api", metavar="https://hote[:port]")
    parser.add_argument("--kind", choices=list(sessions.DRIVERS))
    parser.add_argument("--device")
    parser.add_argument("--options", type=Path)
    parser.add_argument("--ca-file")
    args = parser.parse_args()
    if args.api:
        if not (args.kind and args.device and args.options):
            parser.error("--api exige --kind, --device et --options.")
    elif not args.file or any((args.kind, args.device, args.options, args.ca_file)):
        parser.error("--file seul, ou --api avec ses options, est requis.")
    try:
        raw = _json_file(args.file) if args.file else {}
        if args.api:
            report = collect_api(
                args.db,
                args.account,
                args.base,
                raw,
                origin=args.api,
                device=args.device,
                kind=args.kind,
                options=_json_file(args.options),
                ca_file=args.ca_file,
            )
        else:
            report = replace(args.db, args.account, args.base, raw)
        print(json.dumps(report))
    except OSError, sqlite3.Error, HTTPException, ValueError, RecursionError:
        parser.exit(
            1, "Collecte HA refusée. Vérifier la version, le compte et les données.\n"
        )


if __name__ == "__main__":
    main()
