# SPDX-License-Identifier: GPL-3.0-only
"""Revue locale en lecture seule des accès et des traces d'activité."""

import argparse
import json
import sqlite3
from contextlib import closing
from pathlib import Path

import access_review


def review(path, days, *, now=None):
    """Limiter la preuve au compte courant depuis son dernier provisionnement."""
    uri = Path(path).resolve(strict=True).as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        return access_review.report(db, days, now=now)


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
