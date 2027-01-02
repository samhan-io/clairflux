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
from ipaddress import ip_address
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

import app
import connectors
import equipment
import identity
import inventory
import vendors
from connectors import aws, bigip, fortiroutes, panroutes, snsroutes
from equipment_drivers import EQUIPMENT_DRIVERS

ROUTE_DRIVERS = {
    "snsroutes": snsroutes,
    "fortiroutes": fortiroutes,
    "panroutes": panroutes,
}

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
    if kind == "snapshot":
        return submit_change(
            database,
            account,
            kind,
            device,
            json.loads(text, object_pairs_hook=app.unique_object),
            snapshot=True,
        )
    incoming = vendors.parse(kind, text, device)
    return submit_rows(database, account, kind, device, incoming)


def submit_rows(
    database,
    account,
    kind,
    device,
    incoming,
    *,
    vdom=None,
    pan_options=None,
    equipment_revision=None,
    equipment_transport="api",
):
    """Le serveur revalide chaque règle. Une collecte ne peut jamais décider."""
    incoming = app.engine.normalize(incoming)
    if not incoming or any(row["device"] != device for row in incoming):
        raise ValueError("Équipement incohérent.")
    return submit_change(
        database,
        account,
        kind,
        device,
        incoming,
        vdom=vdom,
        pan_options=pan_options,
        equipment_revision=equipment_revision,
        equipment_transport=equipment_transport,
    )


def _authorize(db, actor):
    if not (
        actor.startswith("svc-")
        and db.execute("SELECT 1 FROM instance WHERE mode='server'").fetchone()
        and db.execute(
            "SELECT 1 FROM accounts WHERE name=? AND role='editor' AND provider='local'",
            (actor,),
        ).fetchone()
    ):
        raise PermissionError


def _registered_equipment(db, equipment_id, revision, transport="api"):
    record = next(
        (row for row in equipment.list_all(db) if row["id"] == equipment_id),
        None,
    )
    if not record or record["archived"] or record["transport"] != transport:
        raise ValueError(f"Équipement {transport.upper()} actif requis.")
    if type(revision) is not int or revision < 1 or revision != record["revision"]:
        raise ValueError("Fiche équipement modifiée ou révision invalide.")
    return record


def _equipment_source(
    database,
    account,
    equipment_id,
    kind,
    revision,
    expected_origin,
    *,
    with_context=False,
):
    """Relire les paramètres du registre sans lancer de connexion à l’équipement."""
    uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=8)) as db, db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        _authorize(db, identity.username(account))
        record = _registered_equipment(db, equipment_id, revision)
    drivers = EQUIPMENT_DRIVERS.get(record["technology"], ())
    if not drivers or (kind is not None and kind not in drivers):
        raise ValueError("Collecteur incompatible avec la technologie enregistrée.")
    host = record["host"]
    port = record["port"]
    if not isinstance(host, str) or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Adresse ou port de gestion invalide.")
    if ":" in host:
        if "%" in host:
            raise ValueError("Une adresse IPv6 de gestion ne peut pas porter de zone.")
        address = ip_address(host)
        if address.version != 6:
            raise ValueError("Adresse IPv6 de gestion invalide.")
        host = f"[{address}]"
    elif not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]*", host):
        raise ValueError("Nom d’hôte de gestion invalide.")
    origin = f"https://{host}:{port}"
    if expected_origin != origin:
        raise ValueError("Origine HTTPS différente de l’origine approuvée.")
    target = (origin, drivers[0] if kind is None else kind, record["id"])
    return (*target, record["context"]) if with_context else target


def check_context(kind, context, options):
    """Refuser avant HTTPS un contexte différent de la fiche approuvée."""
    if not context:
        return
    if not isinstance(options, dict):
        raise ValueError("Options de collecte invalides.")
    if kind in ("fortigate", "fortiroutes", "fortimanager"):
        selected = options.get("vdom", "root")
    elif kind == "panos":
        selected = options.get("vsys", "vsys1")
    elif kind == "bigip":
        selected = str(options.get("route_domain", ""))
    else:
        return
    if selected != context:
        raise ValueError("Le contexte de collecte diffère de la fiche équipement.")


def submit_change(
    database,
    account,
    kind,
    device,
    incoming,
    *,
    ltm=False,
    route_driver=None,
    snapshot=False,
    vdom=None,
    pan_options=None,
    virtual_router=None,
    domains=None,
    equipment_revision=None,
    equipment_transport="api",
    admin_session=None,
    expected_base=None,
    scheduled=None,
    credential_generation=None,
):
    """Réconcilier une projection nommée sans effacer les autres services."""
    actor = identity.username(account)
    uri = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
    with closing(sqlite3.connect(uri, uri=True, timeout=8)) as db, db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN IMMEDIATE")
        if scheduled is not None:
            import device_schedule

            plan, _ = device_schedule.approved(db, device, *scheduled)
            if (
                plan["actor"] != actor
                or plan["kind"] != kind
                or plan["revision"] != equipment_revision
            ):
                raise PermissionError
        elif admin_session is None:
            _authorize(db, actor)
        elif (
            identity.session(db, admin_session) != (actor, "admin")
            or equipment_revision is None
            or not db.execute("SELECT 1 FROM instance WHERE mode='server'").fetchone()
        ):
            raise PermissionError
        if equipment_revision is not None:
            _registered_equipment(db, device, equipment_revision, equipment_transport)
        active, base = app.fetch(db)
        if (
            credential_generation is not None
            and not db.execute(
                "SELECT 1 FROM device_plans WHERE device=? AND generation=? AND sealed<>''",
                (device, credential_generation),
            ).fetchone()
        ):
            raise PermissionError
        if (
            admin_session is not None or scheduled is not None
        ) and base != expected_base:
            raise ValueError("Politique modifiée pendant la collecte.")

        def finish(status, version):
            """Journaliser aussi une collecte sans nouvelle proposition, sans son contenu."""
            identity.event(db, actor, "collection-" + status, device)
            return {"status": status, "id": version}

        previous = app.topology_for(db, base, active)
        profile = previous["profiles"].get(device, {})
        expected = profile.get("vdom")
        if expected and vdom is not None and expected != vdom:
            raise ValueError("Le VDOM demandé ne correspond pas au contexte déclaré.")
        if (
            virtual_router is not None
            and "vsys" in profile
            and virtual_router != profile["virtual_router"]
        ):
            raise ValueError("Le Virtual Router ne correspond pas au contexte déclaré.")
        if pan_options is not None and "vsys" in profile:
            if pan_options.get("vsys", "vsys1") != profile["vsys"]:
                raise ValueError(
                    "Le VSYS demandé ne correspond pas au contexte déclaré."
                )
            # La projection zonée et les règles font l’objet de la même revue.
            # Une liaison existante incompatible sera refusée par le moteur.
            zones = {
                k: pan_options[k] for k in ("from_zone", "to_zone") if k in pan_options
            }
            if "from_zone" in profile and any(
                profile[k] != zones.get(k) for k in ("from_zone", "to_zone")
            ):
                raise ValueError("Paire de zones différente de la projection déclarée.")
            if zones:
                incoming = {
                    "profile": {**profile, **zones},
                    "rules": [
                        {k: v for k, v in row.items() if k != "device"}
                        for row in incoming
                    ],
                }
                snapshot = True
        proposal = "json"
        if snapshot:
            target, topology = inventory.merge(active, previous, device, incoming)
            proposal = "snapshot"
        elif route_driver:
            target = active
            topology = inventory.replace_routes(
                previous, active, device, incoming, route_driver == "snsroutes"
            )
            proposal = "topology"
        elif ltm:
            proposal = "topology"
            target = active
            discovered = incoming.get("profile", {})
            # Contrôler aussi les pairs déclarés, en particulier le parent.
            for number, peer in (domains or {}).items():
                if peer == device:
                    continue
                other = previous["profiles"].get(peer, {})
                if other.get("route_domain") != int(number) or other.get(
                    "chassis"
                ) != discovered.get("chassis"):
                    raise ValueError(
                        "Association de Route Domain incompatible avec l’inventaire."
                    )
            if "route_domain" in profile and any(
                discovered.get(k) != profile[k] for k in ("chassis", "route_domain")
            ):
                raise ValueError(
                    "Le Route Domain collecté ne correspond pas au profil."
                )
            updated_profile = dict(profile or {"kind": "bigip", "filter": "unknown"})
            if discovered:
                # L'absence de parent dans le relevé supprime une ancienne relation.
                updated_profile.pop("parent", None)
                updated_profile.update(discovered)
            ids = {v["id"] for v in incoming["virtuals"]}
            new = {
                **previous,
                "devices": sorted(set(previous["devices"]) | {device}),
                "profiles": {
                    **previous["profiles"],
                    device: updated_profile,
                },
            }
            new["virtuals"] = [
                v
                for v in previous["virtuals"]
                if not (v["device"] == device and v["id"] in ids)
            ] + incoming["virtuals"]
            if incoming["routes"] is not None:
                new["routes"] = [
                    r
                    for r in previous["routes"]
                    if r["device"] != device
                    or r.get(
                        "protocol", "connected" if r["next_hop"] is None else "static"
                    )
                    != "static"
                ] + incoming["routes"]
            topology = app.routing.normalize(new, target)
            if topology == previous:
                return finish("unchanged", base)
        else:
            if [r for r in active if r["device"] == device] == incoming:
                return finish("unchanged", base)
            target = [r for r in active if r["device"] != device] + incoming
            topology = app.routing.normalize(previous, target)
        if topology == previous and not app.diff(active, target):
            return finish("unchanged", base)

        def signature(value):
            if not route_driver:
                return value
            return {
                **value,
                "routes": [
                    {k: v for k, v in r.items() if k != "observed_at"}
                    for r in value["routes"]
                ],
            }

        for row in db.execute(
            # Une proposition issue d'une collecte n'a pas d'échéance. Ne pas
            # la confondre avec une exception temporaire, éventuellement échue.
            """SELECT id,rules,topology FROM versions
               WHERE status='pending' AND base=? AND expires_on=''""",
            (base,),
        ):
            if json.loads(row["rules"]) == target and signature(
                json.loads(row["topology"])
            ) == signature(topology):
                return finish("pending", row["id"])
        result = app.api(
            db,
            "propose",
            {
                "base": base,
                "kind": proposal,
                "text": app.encode(topology if proposal == "topology" else incoming),
                "device": device,
                "note": f"Collecte {kind}",
            },
            actor,
            "editor",
        )
        return finish("created", result["id"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("db", "account"):
        parser.add_argument("--" + key, required=True)
    parser.add_argument("--device")
    parser.add_argument(
        "--kind",
        choices=[*connectors.DRIVERS, *ROUTE_DRIVERS, "bigip", "aws", "snapshot"],
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--aws", action="store_true")
    group.add_argument("--file")
    group.add_argument("--url")
    group.add_argument("--api", metavar="https://hote[:port]")
    group.add_argument("--equipment", metavar="ID", help="Équipement HTTPS du registre")
    parser.add_argument(
        "--revision", type=int, help="Révision approuvée de l’équipement"
    )
    parser.add_argument(
        "--expected-origin", help="Origine HTTPS approuvée, port inclus"
    )
    parser.add_argument("--options", type=Path, help="Fichier JSON sans identifiants")
    parser.add_argument("--ca-file")
    parser.add_argument("--username", default="")
    parser.add_argument("--bearer", action="store_true")
    args = parser.parse_args()
    try:
        if args.equipment is not None:
            if args.device is not None or args.bearer:
                parser.error(
                    "--equipment fixe la cible et exclut --device et --bearer."
                )
            if not args.revision or args.revision < 1:
                parser.error("--equipment exige --revision N.")
            expected_origin = args.expected_origin or os.getenv(
                "CLAIRFLUX_EXPECTED_ORIGIN"
            )
            if not expected_origin:
                parser.error("--equipment exige une origine HTTPS approuvée.")
            args.api, args.kind, args.device, context = _equipment_source(
                args.db,
                args.account,
                args.equipment,
                args.kind,
                args.revision,
                expected_origin,
                with_context=True,
            )
        else:
            if args.revision is not None or args.expected_origin is not None:
                parser.error(
                    "--revision et --expected-origin sont réservés au registre."
                )
            if not args.device or not args.kind:
                parser.error("--device et --kind sont requis hors registre.")
        if args.api or args.aws:
            if args.aws != (args.kind == "aws") or args.kind == "snapshot":
                parser.error("Mode de collecte incohérent.")
            if args.bearer:
                parser.error("--bearer est réservé aux dépôts d’exports.")
            options = (
                json.loads(
                    args.options.read_text(encoding="utf-8-sig"),
                    object_pairs_hook=app.unique_object,
                )
                if args.options
                else {}
            )
            if args.equipment is not None:
                check_context(args.kind, context, options)
            if args.aws:
                if args.ca_file or args.username:
                    parser.error("AWS utilise la configuration du SDK.")
                device = app.engine._label(args.device, "device")
                rows = aws.fetch(SimpleNamespace(device=device), options)
                print(
                    json.dumps(
                        submit_rows(args.db, args.account, "API AWS", device, rows)
                    )
                )
                return
            client = connectors.Client(
                args.api,
                args.device,
                os.getenv("CLAIRFLUX_API_SECRET"),
                args.username,
                args.ca_file,
            )
            if args.kind in ROUTE_DRIVERS:
                routes = ROUTE_DRIVERS[args.kind].fetch(client, options)
                result = submit_change(
                    args.db,
                    args.account,
                    "API " + args.kind,
                    client.device,
                    routes,
                    route_driver=args.kind,
                    virtual_router=options.get("virtual_router")
                    if args.kind == "panroutes"
                    else None,
                    vdom=options.get("vdom", "root")
                    if args.kind == "fortiroutes"
                    else None,
                    equipment_revision=args.revision,
                )
                print(json.dumps({**result, "routes": len(routes)}))
                return
            if args.kind == "bigip":
                change = bigip.fetch(client, options)
                print(
                    json.dumps(
                        submit_change(
                            args.db,
                            args.account,
                            "API BIG-IP",
                            client.device,
                            change,
                            ltm=True,
                            domains=options.get("domains"),
                            equipment_revision=args.revision,
                        )
                    )
                )
                return
            rows = connectors.fetch(args.kind, client, options)
            result = submit_rows(
                args.db,
                args.account,
                "API " + args.kind,
                client.device,
                rows,
                vdom=options.get("vdom", "root")
                if args.kind in ("fortigate", "fortimanager")
                else None,
                pan_options=options if args.kind == "panos" else None,
                equipment_revision=args.revision,
            )
            print(json.dumps({**result, "rules": len(rows)}))
            return
        if args.kind not in (*vendors.PARSERS, "snapshot"):
            parser.error("Ce connecteur exige --api.")
        if args.options or args.ca_file or args.username:
            parser.error("Options réservées à --api.")
        text = read_export(
            args.url if args.url is not None else args.file,
            args.url is not None,
            args.bearer,
        )
        print(json.dumps(submit(args.db, args.account, args.kind, args.device, text)))
    except (
        ValueError,
        OSError,
        HTTPException,
        sqlite3.Error,
        AttributeError,
        KeyError,
        TypeError,
        RecursionError,
        OverflowError,
    ):
        parser.exit(
            1,
            "Collecte refusée. Vérifier la source, le format, la base et le compte technique.\n",
        )


if __name__ == "__main__":
    main()
