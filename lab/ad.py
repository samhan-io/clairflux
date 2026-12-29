# SPDX-License-Identifier: GPL-3.0-only
"""Contrôleur Samba AD éphémère. Uniquement dans le conteneur de laboratoire."""

import os
import secrets
import socket
import subprocess
import time
from contextlib import closing
from pathlib import Path

import app
import identity


def run(*args):
    result = subprocess.run(
        args, check=False, capture_output=True, text=True, timeout=100
    )
    if result.returncode:
        # Les arguments contiennent des mots de passe aléatoires à usage unique.
        print(result.stderr[-1200:].replace(password, "***").replace(admin, "***"))
        raise RuntimeError("Échec du provisionnement")
    return result.stdout.strip()


if __name__ == "__main__":
    assert socket.gethostname() == "dc.ad.test" and Path("/.dockerenv").exists()
    assert {name for _, name in socket.if_nameindex()} == {"lo"}
    admin, password = ["Lab!5" + secrets.token_urlsafe(24) for _ in range(2)]
    print(run("samba", "--version"))
    config = "/tmp/ad/etc/smb.conf"
    run(
        "samba-tool",
        "domain",
        "provision",
        "--realm=AD.TEST",
        "--domain=AD",
        "--server-role=dc",
        "--dns-backend=SAMBA_INTERNAL",
        "--host-ip=127.0.0.1",
        "--targetdir=/tmp/ad",
        "--option=posix:eadb = /tmp/ad/eadb.tdb",
        "--adminpass=" + admin,
    )
    run("samba-tool", "user", "create", "labuser", password, "-s", config)
    run(
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-subj",
        "/CN=dc.ad.test",
        "-addext",
        "subjectAltName=DNS:dc.ad.test",
        "-keyout",
        "/tmp/dc.key",
        "-out",
        "/tmp/dc.pem",
    )
    os.chmod("/tmp/dc.key", 0o600)
    process = subprocess.Popen(
        [
            "samba",
            "-i",
            "--no-process-group",
            "-s",
            config,
            "--option=interfaces=lo",
            "--option=bind interfaces only=yes",
            "--option=tls keyfile=/tmp/dc.key",
            "--option=tls certfile=/tmp/dc.pem",
            "--option=tls cafile=/tmp/dc.pem",
            "--option=server services=ldap,cldap",
        ],
        start_new_session=True,
    )
    try:
        for _ in range(60):
            if process.poll() is not None:
                raise RuntimeError("Arrêt Samba")
            try:
                with socket.create_connection(("127.0.0.1", 636), timeout=0.5):
                    break
            except OSError:
                time.sleep(0.25)
        os.environ.update(
            LDAP_HOST="dc.ad.test",
            LDAP_IDENTITY="{user}@ad.test",
            LDAP_CA="/tmp/dc.pem",
        )
        origin = "https://lab.test"
        client = app.create_app("/tmp/accounts.sqlite", origin).test_client()
        with closing(app.connect("/tmp/accounts.sqlite")) as db, db:
            identity.provision(db, "labuser", "viewer", "ldap")

        def call(route, status, **data):
            r = client.post(
                "/api/" + route, base_url=origin, headers={"Origin": origin}, json=data
            )
            assert r.status_code == status, (route, r.status_code)
            return r.json

        call("login", 200, username="labuser", password=password)
        assert call("session", 200) == {"user": "labuser", "role": "viewer"}
        call("state", 200)
        call("propose", 403)
        call("logout", 200)
        call("state", 401)
        run("samba-tool", "user", "disable", "labuser", "-s", config)
        call("login", 401, username="labuser", password=password)
        print("PASS Samba AD · UPN · LDAPS · viewer · logout · disabled")
    finally:
        process.terminate()
        process.wait(timeout=10)
