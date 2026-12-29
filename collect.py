# SPDX-License-Identifier: GPL-3.0-only
"""Collecte ponctuelle locale ou HTTPS, sans aucune décision de politique."""

import argparse
import json
import os
import re
import sqlite3
import ssl
from contextlib import closing
from http.client import HTTPException, HTTPSConnection
from pathlib import Path
from urllib.parse import urlsplit

import app
import identity
import vendors

LIMIT = 2_000_000


def read_export(source, remote=False, bearer=False):
    """GET direct et borné. Aucun suivi de redirection ni proxy implicite."""
    if not remote:
        if bearer or not Path(source).is_file():
            raise ValueError("Fichier requis")
        with open(source, "rb") as stream:
            raw = stream.read(LIMIT + 1)
    else:
        url = urlsplit(source)
        if (
            url.scheme != "https"
            or not url.hostname
            or url.username is not None
            or url.query
            or url.fragment
            or not url.path.startswith("/")
            or any(c.isspace() or not c.isprintable() for c in source)
            or "\\" in source
            or url.port == 0
        ):
            raise ValueError("URL invalide")
        headers = {}
        if bearer:
            token = os.environ.get("CLAIRFLUX_EXPORT_TOKEN", "")
            if not re.fullmatch(r"[a-zA-Z0-9._~+/-]+=*", token):
                raise ValueError("Jeton absent ou invalide")
            headers["Authorization"] = "Bearer " + token
        with closing(
            HTTPSConnection(
                url.hostname, url.port, timeout=15, context=ssl.create_default_context()
            )
        ) as client:
            client.request("GET", url.path, headers=headers)
            with client.getresponse() as response:
                if (
                    response.status != 200
                    or response.getheader("Content-Encoding", "identity") != "identity"
                ):
                    raise ValueError("Réponse refusée")
                length = response.getheader("Content-Length")
                raw = response.read(LIMIT + 1)
                if length is not None and int(length) != len(raw):
                    raise ValueError("Taille incohérente")
    if len(raw) > LIMIT:
        raise ValueError("Export trop volumineux")
    return raw.decode("utf-8-sig")


def submit(database, account, kind, device, text):
    """Sérialiser le contrôle des doublons et la création dans une transaction."""
    incoming = vendors.parse(kind, text, device)
    actor = identity.username(account)
    uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
    with closing(sqlite3.connect(uri, uri=True, timeout=8)) as db, db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN IMMEDIATE")
        if not (
            actor.startswith("svc-")
            and db.execute("SELECT 1 FROM instance WHERE mode='server'").fetchone()
            and db.execute(
                "SELECT 1 FROM accounts WHERE name=? AND role='editor' AND provider='local'",
                (actor,),
            ).fetchone()
        ):
            raise PermissionError
        active, base = app.fetch(db)
        if [r for r in active if r["device"] == device] == incoming:
            return {"status": "unchanged", "id": base}
        target = [r for r in active if r["device"] != device] + incoming
        topology = app.routing.normalize(app.topology_for(db, base, active), target)
        for row in db.execute(
            "SELECT id,rules,topology FROM versions WHERE status='pending' AND base=?",
            (base,),
        ):
            if (
                json.loads(row["rules"]) == target
                and json.loads(row["topology"]) == topology
            ):
                return {"status": "pending", "id": row["id"]}
        result = app.api(
            db,
            "propose",
            {
                "base": base,
                "kind": kind,
                "text": text,
                "device": device,
                "note": f"Collecte {kind}",
            },
            actor,
            "editor",
        )
        return {"status": "created", **result}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("db", "account", "device"):
        parser.add_argument("--" + key, required=True)
    parser.add_argument("--kind", choices=vendors.PARSERS, required=True)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--file")
    group.add_argument("--url")
    parser.add_argument("--bearer", action="store_true")
    args = parser.parse_args()
    try:
        text = read_export(
            args.url if args.url is not None else args.file,
            args.url is not None,
            args.bearer,
        )
        print(json.dumps(submit(args.db, args.account, args.kind, args.device, text)))
    except ValueError, OSError, HTTPException, sqlite3.Error:
        parser.exit(
            1,
            "Collecte refusée. Vérifier la source, le format, la base et le compte technique.\n",
        )


if __name__ == "__main__":
    main()
