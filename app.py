# SPDX-License-Identifier: GPL-3.0-only
"""ClairFlux · transactions de politique et serveur Web."""

import argparse
import json
import logging
import os
import re
import sqlite3
import webbrowser
from contextlib import closing
from datetime import UTC, date, datetime
from getpass import getpass
from pathlib import Path
from threading import Lock
from urllib.parse import urlsplit

from flask import Flask, jsonify, request, send_from_directory
from waitress import serve

import access_review
import adapters
import compliance
import demo_ha
import device_runner
import device_schedule
import engine
import equipment
import equipment_drivers
import equipment_pg
import identity
import inventory
import return_path
import routing
import session_collect
import stateful
import tls_diagnostic
import tls_events
import tls_runner
import tls_settings
import vendors

logger = logging.getLogger(__name__)
ROOT = Path(__file__).resolve().parent


def encode(data):
    return json.dumps(data, ensure_ascii=False, allow_nan=False)


def init(db, demo_mode=True):
    db.row_factory = sqlite3.Row
    db.execute("""CREATE TABLE IF NOT EXISTS versions (
        id INTEGER PRIMARY KEY, base INTEGER, status TEXT, note TEXT,
        created TEXT DEFAULT CURRENT_TIMESTAMP, decided TEXT, rules TEXT, demo INTEGER NOT NULL)""")
    db.execute("CREATE TABLE IF NOT EXISTS instance(mode TEXT PRIMARY KEY)")
    mode = "demo" if demo_mode else "server"
    existing = db.execute("SELECT mode FROM instance").fetchone()
    populated = db.execute("SELECT 1 FROM versions").fetchone()
    if (existing and existing[0] != mode) or (
        not existing and populated and not demo_mode
    ):
        raise ValueError("Base incompatible avec ce mode de démarrage.")
    db.execute("INSERT OR IGNORE INTO instance VALUES(?)", (mode,))
    columns = {r[1] for r in db.execute("PRAGMA table_info(versions)")}
    if "ticket" not in columns:
        db.execute("ALTER TABLE versions ADD COLUMN ticket TEXT NOT NULL DEFAULT ''")
    if "expires_on" not in columns:
        db.execute(
            "ALTER TABLE versions ADD COLUMN expires_on TEXT NOT NULL DEFAULT ''"
        )
    db.execute("""CREATE TABLE IF NOT EXISTS deployment_evidence (
        version INTEGER, reference TEXT, actor TEXT, recorded TEXT DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY(version, reference))""")
    for name in ("author", "decider", "topology"):
        if name not in columns:
            db.execute(f"ALTER TABLE versions ADD COLUMN {name} TEXT")
    if not populated:
        rules = (
            engine.normalize(
                json.loads((ROOT / "demo.json").read_text(encoding="utf-8-sig"))
            )
            if demo_mode
            else []
        )
        topology = (
            json.loads(
                (ROOT / "examples/topology.json").read_text(encoding="utf-8-sig")
            )
            if demo_mode
            else {}
        )
        db.execute(
            """INSERT INTO versions(base,status,note,decided,rules,demo,author,topology)
        VALUES(0,'accepted',?,CURRENT_TIMESTAMP,?,?,'system',?)""",
            (
                "Démonstration fictive" if demo_mode else "Inventaire initial",
                encode(rules),
                int(demo_mode),
                encode(routing.normalize(topology, rules)),
            ),
        )
    identity.init(db)
    if not demo_mode:
        equipment.init(db)
        tls_settings.init(db)
        device_schedule.init(db)
    db.commit()


def fetch(db, number=None):
    if number is None:
        row = db.execute(
            "SELECT * FROM versions WHERE status='accepted' ORDER BY id DESC LIMIT 1"
        ).fetchone()
    else:
        row = db.execute("SELECT * FROM versions WHERE id=?", (number,)).fetchone()
    if not row:
        raise ValueError("Version introuvable.")
    return json.loads(row["rules"]), row["id"]


def diff(before, after):
    """Compare le contenu et la position dans chaque politique ordonnée."""

    def index(rows):
        counts, result = {}, {}
        for r in rows:
            d = r["device"]
            counts[d] = counts.get(d, 0) + 1
            result[d, r["id"]] = dict(r, position=counts[d])
        return result

    a, b = index(before), index(after)
    return [
        {"device": d, "id": i, "before": a.get((d, i)), "after": b.get((d, i))}
        for d, i in (b | a)
        if a.get((d, i)) != b.get((d, i))
    ]


def unique_object(pairs):
    """Un champ JSON répété rendrait la politique ambiguë."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Clé JSON répétée.")
    return result


def topology_for(db, number, rules):
    if not number:
        return routing.normalize({}, rules)
    raw = db.execute("SELECT topology FROM versions WHERE id=?", (number,)).fetchone()[
        0
    ]
    return routing.normalize(json.loads(raw or "{}"), rules)


def audit_report(rules, version):
    return dict(
        compliance.report(rules),
        version=version,
        generated_at=datetime.now(UTC).isoformat(),
    )


class ActiveVersion:
    """Cache privé à une instance. Les versions acceptées sont immuables.

    La version est relue dans la transaction courante. Identités, historique,
    sessions et résultats de flux ne sont jamais partagés entre les requêtes.
    """

    def __init__(self):
        self.lock = Lock()
        self.version = None

    def snapshot(self, db, route):
        version = db.execute(
            "SELECT id FROM versions WHERE status='accepted' ORDER BY id DESC LIMIT 1"
        ).fetchone()[0]
        with self.lock:
            if self.version != version:
                rules, _ = fetch(db, version)
                compiled = routing.compile_policy(
                    topology_for(db, version, rules), rules
                )
                self.version, self.rules, self.compiled = version, rules, compiled
                self.summary = None
            if route == "state" and self.summary is None:
                self.summary = (
                    audit_report(self.rules, version),
                    routing.graph(self.compiled[0], self.rules),
                )
            return version, self.rules, self.compiled, self.summary


def api(db, route, data, user="demo", role="demo", cache=None):
    """Appliquer une opération locale dans la transaction ouverte par le serveur."""
    if route == "access_review":
        if role != "admin":
            raise PermissionError
        return access_review.report(db, data["days"])
    if route in ("device_schedule", "save_device_schedule"):
        return device_schedule.configure(
            db, data, user, role, route == "save_device_schedule"
        )
    if route in ("tls_config", "save_tls_config"):
        return tls_settings.configure(db, data, user, role, route == "save_tls_config")
    if route in ("equipment", "equipment_history", "save_equipment"):
        if (
            not identity.permissions(role)["equipment_read"]
            or not db.execute("SELECT 1 FROM instance WHERE mode='server'").fetchone()
        ):
            raise PermissionError
        if route == "save_equipment":
            if not identity.permissions(role)["equipment_write"]:
                raise PermissionError
            saved = equipment.save(db, data, user)
            device_schedule.invalidate(db, saved["id"])
            # Une adresse modifiée ne doit jamais hériter du jeton précédent.
            db.execute(
                "UPDATE tls_jobs SET enabled=0,sealed='',generation=generation+1,status='changed' WHERE device=?",
                (saved["id"],),
            )
            return saved
        if route == "equipment_history":
            items = equipment.history(db, data["id"])
            # Les événements antérieurs n'identifient pas la révision de fiche.
            # Ne jamais leur attribuer le transport ou l'hôte actuellement déclarés.
            observations = db.execute(
                """SELECT stamp,action,unixepoch()-unixepoch(stamp) AS age_seconds
                   FROM events WHERE subject=? AND action IN
                   ('collection-created','collection-pending','collection-unchanged')
                   ORDER BY id DESC LIMIT 20""",
                (data["id"],),
            )
            return {"items": items, "collections": [dict(row) for row in observations]}
        return {
            "items": equipment.list_all(db),
            "catalog": list(routing.TARGETS.values()),
            "drivers": equipment_drivers.transports(),
        }
    if route == "propose" and not identity.permissions(role)["propose"]:
        raise PermissionError
    if route == "decide" and not identity.permissions(role)["decide"]:
        raise PermissionError
    if cache and route in ("simulate", "trace", "state"):
        current, rules, compiled, summary = cache.snapshot(db, route)
        topology = compiled[0]
    else:
        rules, current = fetch(db)
        topology = topology_for(db, current, rules)
    if route == "tls_events":
        if (
            not identity.permissions(role)["equipment_read"]
            or not db.execute("SELECT 1 FROM instance WHERE mode='server'").fetchone()
        ):
            raise PermissionError
        if data["base"] != current:
            raise ValueError("Version obsolète.")
        return {
            "items": tls_events.recent(db, current, topology)[:100],
            "collectors": tls_events.status(db, current),
        }
    if route == "trace":
        if data["base"] != current:
            raise ValueError("Version obsolète.")
        if data.get("candidate"):
            candidate = db.execute(
                "SELECT id FROM versions WHERE id=? AND status='pending' AND base=?",
                (data["candidate"], current),
            ).fetchone()
            if not candidate:
                raise ValueError("Demande obsolète.")
            future, number = fetch(db, candidate[0])
            compiled = routing.compile_policy(topology_for(db, number, future), future)
        multipath = data.get("multipath", False)
        if not isinstance(multipath, bool):
            raise ValueError("Le mode multipath doit être booléen.")
        tracer = routing.trace_paths_compiled if multipath else routing.trace_compiled
        roundtrip = data.get("roundtrip", False)
        if not isinstance(roundtrip, bool):
            raise ValueError("Le mode roundtrip doit être booléen.")
        if not (cache or data.get("candidate")):
            compiled = routing.compile_policy(topology, rules)
        start = data.get("return_device")
        if start in ("", None):
            start = None
        elif (
            not roundtrip
            or not isinstance(start, str)
            or start not in compiled[0]["devices"]
        ):
            raise ValueError("Départ de retour invalide pour la version sélectionnée.")
        result = tracer(
            compiled,
            src_port=data.get("src_port"),
            device=data.get("device"),
            **{k: data[k] for k in ("src", "dst", "proto", "port")},
        )
        if not data.get("candidate") and data.get("proto") == "tcp":
            sample = db.execute("SELECT mode FROM instance").fetchone()[0] == "demo"
            if not sample or current == 1:
                tls_diagnostic.attach(
                    db,
                    current,
                    result["paths"] if multipath else [result],
                    data.get("tls_sni", ""),
                    sample=sample,
                    topology=topology,
                    reference=data.get("tls_event", ""),
                )
        # Chaque branche utilise son propre flux traduit et la même version
        # compilée que l’aller. Aucun état de session n'est partagé.
        if roundtrip:
            # Figé pour toutes les branches. Une simulation de changement
            # ne doit jamais hériter des sessions de la politique active.
            evidence = None
            if not data.get("candidate"):
                instant = datetime.now(UTC)
                demo = db.execute(
                    "SELECT demo FROM versions WHERE id=?", (current,)
                ).fetchone()[0]
                if demo:
                    if current == 1:
                        evidence = demo_ha.evidence(
                            compiled[0]["devices"], instant, data
                        )
                else:
                    evidence = session_collect.read(db, current)
                if evidence is not None:
                    index = stateful.prepare(evidence, now=instant)
            budget = return_path.Budget() if multipath else None
            for path in result["paths"] if multipath else [result]:
                # Le champ historique conserve son arrêt au premier choix ambigu.
                path["return_analysis"] = return_path.analyze(
                    compiled, path, start=start
                )
                if multipath:
                    path["return_paths"] = return_path.analyze_paths(
                        compiled, path, start=start, budget=budget
                    )
                if evidence is not None:
                    for analysis in [
                        path["return_analysis"],
                        *path.get("return_paths", {}).get("paths", []),
                    ]:
                        analysis["stateful"] = stateful.correlate(index, path, analysis)
                        analysis["stateful"]["source"] = "demo" if demo else "snapshot"
        return result
    demo = db.execute("SELECT demo FROM versions WHERE id=?", (current,)).fetchone()[0]
    if route == "state":
        history = db.execute(
            """SELECT id,base,status,note,ticket,created,decided,author,decider,expires_on,
               (expires_on<>'' AND expires_on<date('now')) AS expired
               FROM versions ORDER BY id DESC"""
        )
        report, graph = (
            summary
            if cache
            else (audit_report(rules, current), routing.graph(topology, rules))
        )
        registry = None
        if (
            role in identity.ROLES
            and db.execute("SELECT 1 FROM instance WHERE mode='server'").fetchone()
        ):
            registry = equipment.summary(db)
        versions = [dict(row) for row in history]
        evidence = compliance.evidence(report, topology, registry, versions)
        return {
            **(
                {
                    "registered": sum(not row["archived"] for row in registry),
                    "registry": registry,
                }
                if registry is not None
                else {}
            ),
            "topology": topology,
            "graph": graph,
            "vendors": {key: item["vendor"] for key, item in routing.TARGETS.items()},
            "report": {
                **report,
                "review": evidence,
                "reviewed_at": datetime.now(UTC).isoformat(),
            },
            "user": user,
            "role": role,
            "permissions": identity.permissions(role),
            "rules": rules,
            "demo": bool(demo),
            "current": current,
            "findings": report["findings"],
            "history": versions,
        }
    if route == "simulate":
        if data["base"] != current:
            raise ValueError("Version modifiée. Actualisez la page.")
        if data.get("candidate"):
            candidate = db.execute(
                "SELECT id FROM versions WHERE id=? AND status='pending' AND base=?",
                (data["candidate"], current),
            ).fetchone()
            if not candidate:
                raise ValueError("Demande obsolète. Actualisez la page.")
            rules, _ = fetch(db, candidate[0])
        if data["device"] not in {r["device"] for r in rules}:
            if data.get("candidate"):
                return {"action": "absent", "id": None}
            raise ValueError("Équipement inconnu.")
        if cache and not data.get("candidate"):
            return engine.simulate_index(
                compiled[2].get(data["device"], ()),
                data["src"],
                data["dst"],
                data["proto"],
                data["port"],
            )
        return engine.simulate(
            rules, **{k: data[k] for k in ("device", "src", "dst", "proto", "port")}
        )
    if route == "review":
        row = db.execute(
            """SELECT base,ticket,expires_on,(expires_on<>'' AND expires_on<date('now')) AS expired
               FROM versions WHERE id=?""",
            (data["id"],),
        ).fetchone()
        target, _ = fetch(db, data["id"])
        old = fetch(db, row["base"])[0] if row["base"] else []
        audit = audit_report(target, data["id"])
        return {
            "ticket": row["ticket"],
            "expires_on": row["expires_on"],
            "expired": bool(row["expired"]),
            "evidence": [
                dict(item)
                for item in db.execute(
                    "SELECT reference,actor,recorded FROM deployment_evidence WHERE version=? ORDER BY rowid",
                    (data["id"],),
                )
            ],
            "topology": topology_for(db, data["id"], target),
            "previous_topology": topology_for(db, row["base"], old),
            "report": audit,
            "diff": diff(old, target),
            "findings": audit["findings"],
            "rules": target,
        }
    if data["base"] != current:
        raise ValueError("Version modifiée. Actualisez la page.")
    if route == "record_deployment":
        # Déclaration locale append-only. Aucune consultation du système externe.
        if role not in ("admin", "reviewer"):
            raise PermissionError
        if type(data.get("id")) is not int:
            raise ValueError("Numéro de demande invalide.")
        reference = data.get("reference")
        if not isinstance(reference, str) or not re.fullmatch(
            r"[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,79}", reference
        ):
            raise ValueError("Référence de déploiement invalide.")
        changed = db.execute(
            """INSERT OR IGNORE INTO deployment_evidence(version,reference,actor)
            SELECT id,?,? FROM versions WHERE id=? AND base>0 AND status='accepted'""",
            (reference, user, data["id"]),
        )
        if not changed.rowcount:
            raise ValueError("Demande non acceptée ou référence déjà enregistrée.")
        identity.event(db, user, "deployment-reference", data["id"])
        return {}
    if route == "propose":
        # La dernière journée est incluse, selon l'horloge UTC du serveur.
        expires = data.get("expires_on", "")
        if not isinstance(expires, str) or (
            expires
            and (
                not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", expires)
                or date.fromisoformat(expires) < datetime.now(UTC).date()
            )
        ):
            raise ValueError("Date de fin d’exception invalide ou passée.")
        # Référence externe opaque, jamais interprétée comme une URL.
        ticket = data.get("ticket", "")
        if not isinstance(ticket, str) or (
            ticket and not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,79}", ticket)
        ):
            raise ValueError("Référence de ticket invalide (80 caractères maximum).")
        note = data["note"].strip()
        if not 1 <= len(note) <= 180 or not note.isprintable():
            raise ValueError("Indiquez un motif de 1 à 180 caractères.")
        kind = data["kind"]
        updated = topology
        if kind == "snapshot":
            if data.get("replace"):
                raise ValueError("Un relevé ne remplace qu’un équipement.")
            target, updated = inventory.merge(
                rules,
                topology,
                data["device"],
                json.loads(data["text"], object_pairs_hook=unique_object),
            )
        elif kind == "topology":
            target = rules
            updated = routing.normalize(
                json.loads(data["text"], object_pairs_hook=unique_object), rules
            )
        elif kind == "restore":
            target, _ = fetch(db, data["id"])
            updated = topology_for(db, data["id"], target)
            demo = db.execute(
                "SELECT demo FROM versions WHERE id=?", (data["id"],)
            ).fetchone()[0]
        else:
            raw = data["text"].lstrip("\ufeff")
            parsed = (
                json.loads(raw, object_pairs_hook=unique_object)
                if kind == "json"
                else (
                    vendors
                    if kind in ("fortigate", "panos", "checkpoint", "stormshield")
                    else adapters
                ).parse(kind, raw, data["device"])
            )
            if not isinstance(parsed, list) or not parsed:
                raise ValueError("Liste de règles vide ou invalide.")
            if kind == "json":
                # Refuser tout critère supplémentaire plutôt que l’ignorer silencieusement.
                for row in parsed:
                    if not isinstance(row, dict) or set(row) - {"origin"} != set(
                        engine.FIELDS
                    ):
                        raise ValueError(
                            "Le JSON doit reprendre exactement les champs de l’export."
                        )
                    for key in ("src", "dst"):
                        if not isinstance(row[key], str):
                            raise ValueError("Adresse IPv4 ou IPv6 attendue.")
                        adapters.network(row[key])
            incoming = engine.normalize(parsed)
            devices = {r["device"] for r in incoming}
            # Une édition de la démonstration conserve son étiquette.
            # Le premier import externe repart d’un inventaire vierge.
            keep = (
                []
                if demo or data.get("replace")
                else [r for r in rules if r["device"] not in devices]
            )
            target = engine.normalize(keep + incoming)
            if (demo and not data.get("editing")) or data.get("replace"):
                updated = {}
            updated = routing.normalize(updated, target)
            demo = int(demo and data.get("editing") is True)
        if not diff(rules, target) and updated == topology:
            raise ValueError("Aucune différence avec la version active.")
        cursor = db.execute(
            "INSERT INTO versions(base,status,note,rules,demo,author,topology,ticket,expires_on) VALUES(?,'pending',?,?,?,?,?,?,?)",
            (
                current,
                note,
                encode(target),
                demo,
                user,
                encode(updated),
                ticket,
                expires,
            ),
        )
        identity.event(db, user, "propose", cursor.lastrowid)
        return {"id": cursor.lastrowid}
    if route == "decide":
        status = data["status"]
        if status not in ("accepted", "rejected"):
            raise ValueError("Décision invalide.")
        proposal = db.execute(
            "SELECT author FROM versions WHERE id=?", (data["id"],)
        ).fetchone()
        if role != "demo" and proposal and proposal[0] == user:
            raise PermissionError
        change = db.execute(
            """UPDATE versions SET status=?, decider=?, decided=CURRENT_TIMESTAMP
            WHERE id=? AND status='pending' AND base=?
            AND (?='rejected' OR expires_on='' OR expires_on>=date('now'))""",
            (status, user, data["id"], current, status),
        )
        if not change.rowcount:
            raise ValueError("Demande obsolète, échue ou déjà traitée.")
        if status == "accepted":
            db.execute(
                "UPDATE versions SET status='stale', decided=CURRENT_TIMESTAMP WHERE status='pending'"
            )
        identity.event(db, user, status, data["id"])
        return {}
    raise ValueError("Opération inconnue.")


def connect(filename):
    db = sqlite3.connect(filename, timeout=8)
    db.row_factory = sqlite3.Row
    return db


def create_app(filename, origin, demo=False):
    """Le proxy conserve le Host d'origine. Les en-têtes transmis ne sont pas utilisés."""
    parsed = urlsplit(origin)
    local = parsed.hostname == "127.0.0.1" and parsed.scheme == "http"
    if (
        not parsed.hostname
        or parsed.username
        or origin != f"{parsed.scheme}://{parsed.netloc}"
        or (not local and parsed.scheme != "https")
        or (demo and not local)
    ):
        raise ValueError("Origine HTTPS sans chemin requise, sauf en boucle locale.")
    secure = not local
    cookie = "__Host-clairflux" if secure else "clairflux-local"
    app = Flask(__name__, static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = 2_000_000
    with closing(connect(filename)) as db:
        db.execute("PRAGMA journal_mode=WAL")
        init(db, demo)

    active = ActiveVersion()

    @app.after_request
    def headers(response):
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'",
            }
        )
        return response

    @app.get("/healthz")
    def health():
        with closing(connect(filename)) as db:
            db.execute("SELECT id FROM versions LIMIT 1").fetchone()
        return {"ok": True}

    @app.before_request
    def check_origin():
        if request.path != "/healthz" and (
            request.host != parsed.netloc
            or request.method == "POST"
            and request.headers.get("Origin") != origin
        ):
            return {"error": "Origine refusée."}, 403

    @app.get("/")
    @app.get("/<filename>")
    def static_file(filename="index.html"):
        if filename not in (
            "index.html",
            "style.css",
            "app.js",
            "icons.js",
            "overview.js",
            "trace.js",
            "map.js",
            "targets.json",
        ):
            return "", 404
        return send_from_directory(ROOT / "static", filename)

    @app.errorhandler(413)
    def too_large(_):
        return {"error": "Requête trop grande (2 Mo maximum)."}, 413

    @app.post("/api/<route>")
    def dispatch(route):
        if request.mimetype != "application/json":
            return {"error": "JSON requis."}, 415
        try:
            data = json.loads(request.get_data(), object_pairs_hook=unique_object)
            if not isinstance(data, dict):
                raise ValueError("Objet JSON attendu.")
            token = request.cookies.get(cookie, "")
            with closing(connect(filename)) as db, db:
                if route == "login" and not demo:
                    token, status = identity.login(db, data)
                    if not token:
                        return {
                            "error": "Réessayez plus tard."
                            if status == 429
                            else "Connexion refusée."
                        }, status
                    response = jsonify(ok=True)
                    response.set_cookie(
                        cookie,
                        token,
                        max_age=3600,
                        httponly=True,
                        secure=secure,
                        samesite="Strict",
                    )
                    return response
                # Le verrou précède la vérification des droits et de la version.
                db.execute(
                    "BEGIN IMMEDIATE"
                    if route
                    in (
                        "propose",
                        "decide",
                        "record_deployment",
                        "logout",
                        "save_equipment",
                        "save_tls_config",
                        "save_device_schedule",
                    )
                    else "BEGIN"
                )
                who = ("demo", "demo") if demo else identity.session(db, token)
                if route == "session":
                    return {"user": who[0], "role": who[1]} if who else {"user": None}
                if not who:
                    return {"error": "Session requise."}, 401
                if route == "logout":
                    db.execute(
                        "DELETE FROM sessions WHERE digest=?", (identity.digest(token),)
                    )
                    identity.event(db, who[0], "logout")
                    response = jsonify(ok=True)
                    response.delete_cookie(
                        cookie, secure=secure, httponly=True, samesite="Strict"
                    )
                    return response
                if route in ("device_test", "device_collect", "tls_test", "tls_now"):
                    if demo or who[1] != "admin":
                        raise PermissionError
                    # Libérer la transaction avant toute communication distante.
                    db.commit()
                    import device_actions

                    return device_actions.execute(filename, route, data, *who, token)
                return api(db, route, data, *who, cache=active)
        except equipment_pg.EquipmentUnavailable:
            return {"error": "Registre PostgreSQL indisponible."}, 503
        except PermissionError:
            return {"error": "Droits insuffisants ou demande personnelle."}, 403
        except (
            ValueError,
            TypeError,
            KeyError,
            AttributeError,
            RecursionError,
            OverflowError,
            sqlite3.ProgrammingError,
        ) as exc:
            return {
                "error": str(exc)[:360]
                if isinstance(exc, ValueError)
                else "Champs invalides."
            }, 400
        except sqlite3.OperationalError:
            logger.exception("Stockage indisponible")
            return {"error": "Stockage indisponible."}, 503

    return app


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--bind", choices=("127.0.0.1", "0.0.0.0"), default="127.0.0.1")
    parser.add_argument("--demo", action="store_true")
    parser.add_argument("--db")
    parser.add_argument("--open", action="store_true")
    parser.add_argument("--account")
    parser.add_argument("--role", choices=(*identity.ROLES, "disabled"))
    parser.add_argument("--ldap", action="store_true")
    args = parser.parse_args()
    if args.demo and (args.bind != "127.0.0.1" or args.account):
        parser.error("Démonstration locale uniquement.")
    filename = args.db or (
        "demo.sqlite" if args.demo else os.getenv("CLAIRFLUX_DB", "policies.sqlite")
    )
    if args.account:
        if not args.role:
            parser.error("--role requis")
        password = None
        if not args.ldap and args.role != "disabled":
            password = getpass("Mot de passe : ")
            if password != getpass("Confirmation : "):
                parser.error("Les mots de passe diffèrent.")
        with closing(connect(filename)) as db, db:
            init(db, False)
            identity.provision(
                db, args.account, args.role, "ldap" if args.ldap else "local", password
            )
    else:
        origin = f"http://127.0.0.1:{args.port}"
        if not args.demo:
            origin = os.getenv("CLAIRFLUX_ORIGIN", origin)
        if args.bind != "127.0.0.1" and not origin.startswith("https://"):
            parser.error("CLAIRFLUX_ORIGIN HTTPS obligatoire.")
        application = create_app(filename, origin, args.demo)
        logger.info("Origine %s, démonstration=%s", origin, args.demo)
        if args.open:
            webbrowser.open(origin)
        workers = (
            []
            if args.demo
            else [tls_runner.start(filename), device_runner.start(filename)]
        )
        try:
            serve(
                application,
                host=args.bind,
                port=args.port,
                threads=6,
                max_request_body_size=2100000,
                expose_tracebacks=False,
            )
        finally:
            for worker in workers:
                worker.set()
