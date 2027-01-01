# SPDX-License-Identifier: GPL-3.0-only
"""Comparer hors écriture le journal SQLite et les révisions PostgreSQL."""

import argparse
import json
import sqlite3
from collections import defaultdict
from contextlib import closing
from itertools import zip_longest
from pathlib import Path

import equipment_pg


def compare(events, revisions):
    """Aligner par ordre et par fiche, sans inférer une correction après un trou."""
    local = defaultdict(list)
    remote = defaultdict(list)
    archived = {}
    for device, actor, action in events:
        local[device].append((actor, action))
    for device, number, actor, flag in revisions:
        action = "equipment-create"
        if device in archived:
            action = "equipment-update"
            if flag != archived[device]:
                action = "equipment-archive" if flag else "equipment-restore"
        archived[device] = flag
        remote[device].append((number, actor, action))
    issues = []
    for device in sorted(local.keys() | remote.keys()):
        pairs = zip_longest(local[device], remote[device])
        for position, (event, row) in enumerate(pairs, 1):
            if event is None or row is None or row != (position, *event):
                issues.append(
                    {
                        "device": device,
                        "first_difference": position,
                        "events": len(local[device]),
                        "revisions": len(remote[device]),
                    }
                )
                break
    return {"devices": len(archived), "differences": issues}


def check(path):
    """Une lecture cohérente par base. Suspendre les écritures pendant le contrôle."""
    from psycopg import sql

    uri = Path(path).resolve(strict=True).as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        db.execute("BEGIN")
        registry = equipment_pg.external(db)
        if not registry:
            raise equipment_pg.EquipmentUnavailable("Registre PostgreSQL requis.")
        events = db.execute("""SELECT subject, actor, action FROM events
            WHERE action IN ('equipment-create','equipment-update',
                             'equipment-archive','equipment-restore') ORDER BY id""")
        with equipment_pg.connection() as conn:
            conn.execute("SET TRANSACTION READ ONLY")
            rows = conn.execute(
                sql.SQL("""SELECT snapshot->>'id', revision,
                changed_by, snapshot->'archived' FROM {} ORDER BY folded, revision""").format(
                    equipment_pg._table(registry)
                )
            )
            return compare(events, rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True)
    args = parser.parse_args()
    try:
        report = check(args.db)
    except OSError, sqlite3.Error, equipment_pg.EquipmentUnavailable:
        parser.error("Contrôle impossible. Vérifier les bases et leur liaison.")
    print(json.dumps(report, indent=2))
    raise SystemExit(int(bool(report["differences"])))
