# SPDX-License-Identifier: GPL-3.0-only
"""Registre SQLite des équipements, indépendant des versions de politique.

L'identifiant logique reste stable même si l'adresse de gestion change.
Plusieurs contextes peuvent partager une adresse. La liaison PostgreSQL est contrôlée avant chaque accès.
"""

import json
import re
from contextlib import contextmanager
from ipaddress import ip_address
from unicodedata import normalize

import engine
import equipment_pg
import identity
import routing

_FIELDS = (
    "id",
    "technology",
    "transport",
    "host",
    "port",
    "model",
    "release",
    "site",
    "context",
    "archived",
    "revision",
)
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
# Les champs descriptifs ne sont pas un coffre. Rejeter les formes usuelles
# de paramètres de connexion sans prétendre reconnaître un secret arbitraire.
_FORBIDDEN = re.compile(
    r"://|(?:^|\s)//|\S+:\S+@|-----BEGIN |(?:^|\s)(?:bearer|basic)\s+\S+"
    r"|(?:password|passwd|pwd|mot de passe|secret|token|api[_ -]?key|authorization|private[_ -]?key)\s*[:=]",
    re.IGNORECASE,
)


def init(db):
    """Initialisation idempotente. La table d’audit appartient à identity.init."""
    db.execute("""
        CREATE TABLE IF NOT EXISTS equipment (
            key_folded TEXT NOT NULL PRIMARY KEY,
            id TEXT NOT NULL UNIQUE,
            technology TEXT NOT NULL,
            transport TEXT NOT NULL CHECK(transport IN ('api','ssh')),
            host TEXT NOT NULL,
            port INTEGER NOT NULL CHECK(port BETWEEN 1 AND 65535),
            model TEXT NOT NULL,
            release TEXT NOT NULL,
            site TEXT NOT NULL,
            context TEXT NOT NULL,
            archived INTEGER NOT NULL CHECK(archived IN (0,1)),
            revision INTEGER NOT NULL CHECK(revision > 0)
        )
    """)

    db.execute("""
        CREATE TABLE IF NOT EXISTS equipment_history (
            device TEXT NOT NULL,
            revision INTEGER NOT NULL,
            snapshot TEXT NOT NULL,
            changed_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
            changed_by TEXT NOT NULL,
            PRIMARY KEY (device, revision)
        ) WITHOUT ROWID
    """)
    # INSERT OR REPLACE peut contourner un contrôle DELETE si les déclencheurs
    # récursifs sont désactivés. Vérifier également l'unicité avant insertion.
    db.execute("""CREATE TRIGGER IF NOT EXISTS equipment_history_insert
        BEFORE INSERT ON equipment_history
        WHEN EXISTS (SELECT 1 FROM equipment_history WHERE device=NEW.device AND revision=NEW.revision)
        BEGIN SELECT RAISE(ABORT, 'Révision déjà présente'); END""")
    db.execute("""CREATE TRIGGER IF NOT EXISTS equipment_history_update
        BEFORE UPDATE ON equipment_history
        BEGIN SELECT RAISE(ABORT, 'Révision immuable'); END""")
    db.execute("""CREATE TRIGGER IF NOT EXISTS equipment_history_delete
        BEFORE DELETE ON equipment_history
        BEGIN SELECT RAISE(ABORT, 'Révision immuable'); END""")

    with _transaction(db):
        equipment_pg.bind(db)


def fold(name):
    return normalize("NFC", name.casefold())


def history(db, device_id):
    if equipment_pg.external(db):
        return equipment_pg.latest(db, engine._label(device_id, "id"))
    return local_history(db, device_id)


def summary(db):
    """Vue minimale du parc destinée au tableau de bord."""
    if equipment_pg.external(db):
        rows = equipment_pg.latest(db)
    else:
        cursor = db.execute("""SELECT e.id,e.site,e.technology,e.revision,e.archived,h.changed_at,h.changed_by
            FROM equipment e LEFT JOIN equipment_history h ON h.device=e.id AND h.revision=e.revision""")
        rows = [
            dict(zip([c[0] for c in cursor.description], row, strict=True))
            for row in cursor
        ]
    return [
        {
            k: r[k]
            for k in (
                "id",
                "site",
                "technology",
                "revision",
                "archived",
                "changed_at",
                "changed_by",
            )
        }
        for r in sorted(rows, key=lambda x: x["changed_at"] or "", reverse=True)
    ]


def local_history(db, device_id):
    """Les révisions incluent les changements antérieurs à un archivage."""
    device_id = engine._label(device_id, "id")
    rows = db.execute(
        """SELECT snapshot,changed_at,changed_by FROM equipment_history
        WHERE device=? ORDER BY revision DESC""",
        (device_id,),
    )
    return [
        {**json.loads(snapshot), "changed_at": stamp, "changed_by": user}
        for snapshot, stamp, user in rows
    ]


def list_all(db):
    if equipment_pg.external(db):
        return [{k: r[k] for k in _FIELDS} for r in equipment_pg.latest(db)]
    return local_list(db)


def local_list(db):
    """Inclure les fiches archivées pour permettre leur restauration."""
    rows = db.execute("""SELECT id,technology,transport,host,port,model,release,
        site,context,archived,revision FROM equipment ORDER BY key_folded""")
    result = []
    for row in rows:
        item = dict(zip(_FIELDS, row, strict=True))
        item["archived"] = bool(item["archived"])
        result.append(item)
    return result


def _host(raw):
    if (
        not isinstance(raw, str)
        or not raw.isprintable()
        or not 1 <= len(raw) <= 254
        or "%" in raw
    ):
        raise ValueError("Adresse de gestion invalide.")
    try:
        return str(ip_address(raw))
    except ValueError:
        pass
    host = raw.lower().removesuffix(".")
    # Refuser les notations numériques ambiguës acceptées par certains résolveurs.
    labels = host.split(".")
    if (
        len(host) > 253
        or not all(_LABEL.fullmatch(label) for label in labels)
        or all(re.fullmatch(r"(?:[0-9]+|0x[0-9a-f]+)", label) for label in labels)
    ):
        raise ValueError("Adresse IPv4, IPv6 ou nom DNS sans port attendu.")
    return host


def _validate(data):
    if not isinstance(data, dict) or data.keys() != set(_FIELDS):
        raise ValueError("Champs de la fiche équipement invalides.")
    result = {}
    for key in ("id", "model", "release", "site", "context"):
        raw = data[key]
        if (
            not isinstance(raw, str)
            or len(raw) > 160
            or (raw and not raw.isprintable())
            or _FORBIDDEN.search(raw)
        ):
            raise ValueError(
                "Champ de fiche invalide. Les URL et secrets sont interdits."
            )
        result[key] = engine._label(raw, key, allow_empty=key != "id")
    technology = data["technology"]
    if not isinstance(technology, str) or technology not in routing.TARGETS:
        raise ValueError("Technologie absente du catalogue.")
    transport = data["transport"]
    if transport not in ("api", "ssh"):
        raise ValueError("Transport attendu : ssh ou api.")
    port = data["port"]
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Le port doit être un entier de 1 à 65535.")
    revision = data["revision"]
    if type(revision) is not int or not 0 <= revision < 2**63 - 1:
        raise ValueError("Révision de fiche invalide.")
    return {
        **result,
        "technology": technology,
        "transport": transport,
        "host": _host(data["host"]),
        "port": port,
        "revision": revision,
        "archived": engine._flag(data["archived"], "archived"),
    }


@contextmanager
def _transaction(db):
    """L’API peut avoir déjà réservé l’écriture pour vérifier la session."""
    nested = db.in_transaction
    db.execute("SAVEPOINT equipment_save" if nested else "BEGIN IMMEDIATE")
    try:
        yield
        db.execute("RELEASE equipment_save" if nested else "COMMIT")
    except BaseException:
        if db.in_transaction:
            if nested:
                db.execute("ROLLBACK TO equipment_save")
                db.execute("RELEASE equipment_save")
            else:
                db.rollback()
        raise


def save(db, data, user):
    """Enregistrer une révision et son événement dans la même transaction."""
    item = _validate(data)
    # La collation SQLite NOCASE ne couvre pas les identifiants accentués.
    key = fold(item["id"])
    with _transaction(db):
        if equipment_pg.external(db):
            return equipment_pg.append(db, item, user, key)
        existing = db.execute(
            "SELECT id,revision,archived FROM equipment WHERE key_folded=?", (key,)
        ).fetchone()
        if existing and (existing[0] != item["id"] or item["revision"] == 0):
            raise ValueError("Identifiant d’équipement déjà utilisé.")
        if item["revision"] != (existing[1] if existing else 0):
            raise ValueError(
                "Révision obsolète ou équipement absent. Actualisez le registre."
            )
        item["revision"] += 1
        params = {**item, "key_folded": key}
        if existing:
            action = "equipment-update"
            if bool(existing[2]) != item["archived"]:
                action = (
                    "equipment-archive" if item["archived"] else "equipment-restore"
                )
            db.execute(
                """UPDATE equipment SET technology=:technology,transport=:transport,
                host=:host,port=:port,model=:model,release=:release,site=:site,context=:context,
                archived=:archived,revision=:revision WHERE key_folded=:key_folded""",
                params,
            )
        else:
            action = "equipment-create"
            db.execute(
                """INSERT INTO equipment
                (key_folded,id,technology,transport,host,port,model,release,site,context,archived,revision)
                VALUES(:key_folded,:id,:technology,:transport,:host,:port,:model,:release,:site,:context,:archived,:revision)""",
                params,
            )
        db.execute(
            """INSERT INTO equipment_history(device,revision,snapshot,changed_by)
            VALUES(?,?,?,?)""",
            (item["id"], item["revision"], json.dumps(item, ensure_ascii=False), user),
        )
        identity.event(db, user, action, item["id"])
    return item
