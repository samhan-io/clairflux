# SPDX-License-Identifier: GPL-3.0-only
"""Relever la télémétrie TLS BIG-IP pour la version et la fiche approuvées."""

import argparse
import json
import math
import os
import re
import sqlite3
import stat
import time
from contextlib import closing
from datetime import UTC
from http.client import HTTPException
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import collect
import identity
import session_collect
import tls_events
from connectors import Client, ltm_events
from vendors import check

MAX_BYTES = 2_000_000
MAX_LINE = 2048
_HOST = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,252}")
_BSD = ltm_events._LOCAL.replace(
    "[A-Z][a-z]{2}", "(?:" + "|".join(ltm_events._MONTHS) + ")"
)
_PREFIX = re.compile(
    rf"(?:{ltm_events._RFC3339}|{_BSD}) +(?P<host>[a-zA-Z0-9_.-]+) +\S"
)


def _file_lines(path):
    """Ouvrir de nouveau le fichier courant et ne conserver que des lignes entières."""
    fd = os.open(
        path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    )
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        check(stat.S_ISREG(info.st_mode), "Fichier de journal ordinaire requis.")
        start = max(0, info.st_size - MAX_BYTES)
        if start:
            stream.seek(start - 1)
            aligned = stream.read(1) == b"\n"
        else:
            aligned = True
        # La borne de fin est celle de l'ouverture même si le fichier grossit.
        data = stream.read(info.st_size - start)
        if len(data) != info.st_size - start:
            # Troncature pendant la lecture. Le prochain passage relira l'inode courant.
            return []
    lines = data.split(b"\n")[:-1]
    return [
        line.decode("utf-8", errors="replace")
        for line in lines[0 if aligned else 1 :]
        if len(line) <= MAX_LINE + 1
    ]


def _selected(lines, hostname):
    for raw in lines:
        line = raw.removesuffix("\r")
        if len(line) > MAX_LINE or not line.isprintable() or "\ufffd" in line:
            continue
        prefix = _PREFIX.match(line)
        if prefix and prefix["host"] == hostname:
            yield line


def _check_target(db, actor, args, device):
    topology = session_collect._active(db, actor, args.base)
    record = collect._registered_equipment(db, device, args.revision)
    profile = topology["profiles"].get(device, {})
    check(
        record["technology"] == profile.get("technology") == "f5-bigip-ltm",
        "Profil F5 BIG-IP LTM requis.",
    )
    if record["context"]:
        check(
            record["context"] == str(profile.get("route_domain", 0)),
            "Route Domain différent de la fiche du registre.",
        )


def poll(args):
    """Lire un relevé, puis revérifier identité et version avant écriture."""
    check(
        isinstance(args.hostname, str) and _HOST.fullmatch(args.hostname),
        "Nom syslog invalide.",
    )
    tz = UTC if args.timezone == "UTC" else ZoneInfo(args.timezone)
    actor = identity.username(args.account)
    origin, _, device = collect._equipment_source(
        args.db, actor, args.equipment, "bigip", args.revision, args.expected_origin
    )
    with closing(session_collect._connect(args.db, "ro")) as db, db:
        db.execute("BEGIN")
        _check_target(db, actor, args, device)
    if args.syslog is None:
        client = Client(
            origin, device, os.environ.get("CLAIRFLUX_API_SECRET"), ca_file=args.ca_file
        )
        lines = ltm_events.fetch(client)
    else:
        lines = _file_lines(args.syslog)
    selected = list(_selected(lines, args.hostname))
    with closing(session_collect._connect(args.db, "rw")) as db, db:
        db.execute("BEGIN IMMEDIATE")
        _check_target(db, actor, args, device)
        count = tls_events.store(db, args.base, device, args.revision, selected, tz)
        if count > 0:
            identity.event(db, actor, "tls-events", device)
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--account", required=True)
    parser.add_argument("--base", required=True, type=int)
    parser.add_argument("--equipment", required=True)
    parser.add_argument("--revision", required=True, type=int)
    parser.add_argument(
        "--expected-origin", default=os.environ.get("CLAIRFLUX_EXPECTED_ORIGIN")
    )
    parser.add_argument("--ca-file")
    parser.add_argument("--syslog", type=Path)
    parser.add_argument(
        "--timezone", required=True, help="Fuseau IANA du journal, ou UTC"
    )
    parser.add_argument(
        "--hostname", required=True, help="Nom exact du BIG-IP dans le journal"
    )
    parser.add_argument(
        "--interval", type=float, default=5, help="Secondes entre deux relevés"
    )
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    if not args.expected_origin:
        parser.error("--expected-origin ou CLAIRFLUX_EXPECTED_ORIGIN est requis.")
    if not math.isfinite(args.interval) or args.interval < 1:
        parser.error(
            "--interval doit être un nombre de secondes supérieur ou égal à 1."
        )
    try:
        while True:
            print(json.dumps({"inserted": poll(args)}), flush=True)
            if args.once:
                return
            time.sleep(args.interval)
    except KeyboardInterrupt:
        return
    except (
        OSError,
        sqlite3.Error,
        HTTPException,
        ValueError,
        ZoneInfoNotFoundError,
        RecursionError,
        OverflowError,
    ):
        parser.exit(
            1,
            "Relevé TLS refusé. Vérifier la source, la fiche et la version actives.\n",
        )


if __name__ == "__main__":
    main()
