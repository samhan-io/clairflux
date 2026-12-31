# SPDX-License-Identifier: GPL-3.0-only
"""Collecte iControl REST des profils de VIP ou intégration de preuves TLS."""

import argparse
import os
import re
import socket
import sqlite3
import ssl
from contextlib import closing
from datetime import UTC, datetime
from http.client import HTTPException
from ipaddress import ip_address
from pathlib import Path

import collect
import identity
import session_collect
import tls_diagnostic
from connectors import Client, bigip, bigip_tls
from vendors import check


def _target(topology, device, virtual, ip, port):
    profile = topology["profiles"].get(device, {})
    check(profile.get("technology") == "f5-bigip-ltm", "Profil F5 BIG-IP LTM requis.")
    for v in topology["virtuals"]:
        if v["device"] == device and v["id"] == virtual and v["proto"] == "tcp":
            check(
                any(m["ip"] == ip and m["port"] == port for m in v["members"]),
                "Membre absent du pool.",
            )
            return v
    raise ValueError("VIP TCP absente de la version active.")


def store(path, account, base, raw, revision=None):
    actor = identity.username(account)
    row = tls_diagnostic.normalize(raw)
    with closing(session_collect._connect(path, "rw")) as db, db:
        db.execute("BEGIN IMMEDIATE")
        topology = session_collect._active(db, actor, base)
        if revision is not None:
            collect._registered_equipment(db, row["device"], revision)
        v = _target(
            topology, row["device"], row["virtual"], row["member"], row["member_port"]
        )
        check(
            v["vip"] == row["vip"] and v["port"] == row["port"],
            "Adresse de VIP différente.",
        )
        tls_diagnostic.save(db, base, row)
        identity.event(db, actor, "tls-observation", row["device"])


def member_certificate(host, port, sni, pin):
    """Lire uniquement le certificat public du membre explicitement désigné.

    L'empreinte attendue est fixée hors bande. L’examen doit rester possible
    après expiration. Aucun secret ou message applicatif ne passe sur ce canal.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    check(isinstance(pin, str) and re.fullmatch(r"[a-fA-F0-9]{64}", pin))
    host = str(ip_address(host))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with (
        socket.create_connection((host, port), timeout=5) as sock,
        context.wrap_socket(sock, server_hostname=sni or None) as peer,
    ):
        cert = x509.load_der_x509_certificate(peer.getpeercert(binary_form=True))
        # Clôturer le canal de métadonnées avant de libérer la socket.
        try:
            peer.settimeout(1)
            peer.unwrap().close()
        except OSError:
            pass
        check(
            cert.fingerprint(hashes.SHA256()).hex() == pin.lower(),
            "Empreinte du membre différente.",
        )
        return cert


def native(args):
    origin, _, device, context = collect._equipment_source(
        args.db,
        args.account,
        args.equipment,
        "bigip",
        args.revision,
        args.expected_origin,
        with_context=True,
    )
    member = str(ip_address(args.member))
    with closing(session_collect._connect(args.db, "ro")) as db:
        topology = session_collect._active(
            db, identity.username(args.account), args.base
        )
        v = _target(topology, device, args.virtual, member, args.member_port)
    if context:
        check(
            context == str(topology["profiles"][device].get("route_domain", 0)),
            "Contexte de registre différent.",
        )
    client = Client(
        origin, device, os.environ.get("CLAIRFLUX_API_SECRET"), ca_file=args.ca_file
    )
    sni = args.sni.strip().lower()
    legs, vs = bigip_tls.fetch(client, args.virtual, sni)
    address, port = bigip._endpoint(vs["destination"])
    literal, domain = bigip._domain_suffix(address)
    profile = topology["profiles"][device]
    check(
        str(ip_address(literal)) == v["vip"]
        and port == v["port"]
        and vs["pool"] == v["pool"],
        "VIP ou pool modifié.",
    )
    if domain is not None:
        check(domain == profile.get("route_domain", 0), "Route Domain différent.")
    if args.member_pem or args.probe_sha256:
        # Certificat public du membre relevé par l’opérateur, jamais la clé du profil.
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes

        check(legs["server"]["enabled"] is True and legs["server"]["profile"])
        if args.member_pem:
            with args.member_pem.open("rb") as stream:
                pem = stream.read(65537)
            check(len(pem) <= 65536 and pem.count(b"-----BEGIN ") == 1)
            cert = x509.load_pem_x509_certificate(pem)
        else:
            cert = member_certificate(
                member, args.member_port, legs["server"]["sni"], args.probe_sha256
            )
        legs["server"].update(
            cert="SHA256 " + cert.fingerprint(hashes.SHA256()).hex(),
            expires_at=cert.not_valid_after_utc.isoformat(),
        )
    row = dict(
        device=device,
        virtual=args.virtual,
        src="",
        src_port=0,
        vip=v["vip"],
        port=port,
        member=member,
        member_port=args.member_port,
        sni=sni,
        observed_at=datetime.now(UTC).isoformat(),
        **legs,
    )
    store(args.db, args.account, args.base, row, args.revision)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True)
    parser.add_argument("--base", type=int, required=True)
    parser.add_argument("--account", required=True)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--file", type=Path)
    group.add_argument("--equipment")
    parser.add_argument("--expected-origin")
    parser.add_argument("--revision", type=int)
    parser.add_argument("--sni", default="")
    parser.add_argument("--virtual")
    parser.add_argument("--member")
    parser.add_argument("--member-port", type=int)
    cert = parser.add_mutually_exclusive_group()
    cert.add_argument("--member-pem", type=Path)
    cert.add_argument(
        "--probe-sha256", help="Empreinte SHA-256 autorisée du membre à interroger"
    )
    parser.add_argument("--ca-file")
    args = parser.parse_args()
    try:
        if args.file:
            store(
                args.db, args.account, args.base, session_collect._json_file(args.file)
            )
        else:
            if not all(
                (
                    args.expected_origin,
                    args.revision,
                    args.virtual,
                    args.member,
                    args.member_port,
                )
            ):
                parser.error("Origine, révision, VIP, membre et port requis.")
            native(args)
    except (
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        OSError,
        sqlite3.Error,
        HTTPException,
        RecursionError,
        OverflowError,
    ):
        parser.exit(
            1,
            "Relevé TLS refusé. Vérifier les droits, la version, les profils et le format des preuves.\n",
        )
    print("Relevé TLS enregistré.")


if __name__ == "__main__":
    main()
