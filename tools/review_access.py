# SPDX-License-Identifier: GPL-3.0-only
"""Revue locale en lecture seule des accès et des traces d'activité."""

import argparse
import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

import identity


def review(path, days, *, now=None):
    """Limiter la preuve au compte courant depuis son dernier provisionnement."""
    if type(days) is not int or not 1 <= days <= 3650:
        raise ValueError("Période attendue de 1 à 3650 jours.")
    now = (now or datetime.now(UTC)).replace(microsecond=0)
    cutoff = now - timedelta(days=days)
    uri = Path(path).resolve(strict=True).as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        if not db.execute("SELECT 1 FROM instance WHERE mode='server'").fetchone():
            raise ValueError("Base serveur requise.")
        # Ne lire ni les mots de passe ni les identifiants de session.
        rows = db.execute("""SELECT name,role,provider FROM accounts ORDER BY name""")
        accounts = {row["name"]: row for row in rows}
        changes, activity = {}, {}
        for event in db.execute("""SELECT actor,subject,action,stamp FROM events
            WHERE (actor='console' AND action GLOB 'account-*')
               OR action IN ('login','propose','ha-snapshot-replace','tls-observation','tls-events',
                             'collection-created','collection-pending','collection-unchanged')
            ORDER BY id"""):
            if event["action"].startswith("account-"):
                name = event["subject"]
                if name in accounts:
                    changes[name] = event["stamp"]
                    activity.pop(name, None)
                continue
            name = event["actor"]
            if name not in accounts:
                continue
            # Les collecteurs ne se connectent jamais via le formulaire Web.
            if identity._interactive(accounts[name]) != (event["action"] == "login"):
                continue
            activity[name] = event
        result = []
        for name, row in accounts.items():
            web = identity._interactive(row)
            service = identity.collector(row)
            event = activity.get(name) if web or service else None
            state = "unknown" if web or service else "disabled"
            if event:
                stamp = datetime.fromisoformat(event["stamp"]).replace(tzinfo=UTC)
                if stamp <= now:
                    state = "recent" if stamp >= cutoff else "older"
            result.append(
                dict(
                    row,
                    web=web,
                    collector=service,
                    web_permissions=identity.permissions(row["role"]) if web else {},
                    provisioned_at_utc=changes.get(name),
                    activity=state,
                    last_evidence_utc=event["stamp"] if event else None,
                    evidence_type=event["action"] if event else None,
                )
            )
    return {"reviewed_at": now.isoformat(), "days": days, "accounts": result}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True)
    parser.add_argument("--days", type=int, required=True)
    args = parser.parse_args()
    try:
        report = review(args.db, args.days)
    except ValueError, sqlite3.Error, OSError:
        parser.error("Vérifier la base serveur et la période de 1 à 3650 jours.")
    print(json.dumps(report, indent=2))
