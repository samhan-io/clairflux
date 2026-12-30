# SPDX-License-Identifier: GPL-3.0-only
"""Relevés FortiGate par OpenSSH local et projection facultative en proposition."""

import argparse
import json
import re
import shutil
import sqlite3
import subprocess
from contextlib import closing
from ipaddress import ip_address
from pathlib import Path
from threading import Thread

import collect
import identity
import vendors

TIMEOUT = 25
_SCRIPT = {
    "status": b"get system status\nexit\n",
    "policy": b"get system status\nshow firewall policy\nexit\n",
}


def _host(host):
    if isinstance(host, str) and "%" not in host:
        try:
            return str(ip_address(host))
        except ValueError:
            if re.fullmatch(
                r"(?=.{1,253}\.?$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
                r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?",
                host,
            ):
                return host
    raise ValueError("Hôte SSH invalide.")


def _file(value):
    path = Path(value).resolve(strict=True)
    vendors.check(
        path.is_file()
        and all(c.isprintable() for c in str(path))
        and not set(str(path)) & set('%"$'),
        "Chemin de clé ou known_hosts invalide.",
    )
    return path.as_posix()


def _argv(device, user, key, known_hosts):
    vendors.check(
        isinstance(user, str)
        and re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}", user)
    )
    port = device["port"]
    vendors.check(type(port) is int and 1 <= port <= 65535)
    host = _host(device["host"])
    executable = shutil.which("ssh")
    vendors.check(executable, "Client OpenSSH introuvable.")
    options = [
        "BatchMode=yes",
        "StrictHostKeyChecking=yes",
        "UpdateHostKeys=no",
        "VerifyHostKeyDNS=no",
        "GlobalKnownHostsFile=none",
        f'UserKnownHostsFile="{_file(known_hosts)}"',
        "IdentitiesOnly=yes",
        "IdentityAgent=none",
        "CertificateFile=none",
        "PasswordAuthentication=no",
        "KbdInteractiveAuthentication=no",
        "PreferredAuthentications=publickey",
        "ConnectTimeout=8",
        "ConnectionAttempts=1",
        "ClearAllForwardings=yes",
        "ForwardAgent=no",
        "ForwardX11=no",
        "ControlMaster=no",
        "RequestTTY=no",
        "LogLevel=ERROR",
    ]
    return [
        executable,
        "-F",
        "none",
        "-T",
        "-i",
        _file(key),
        *(arg for option in options for arg in ("-o", option)),
        "-l",
        user,
        "-p",
        str(port),
        "--",
        host,
    ]


def _read(argv, script):
    """Interrompre ssh dès la limite de taille ou de temps, sans journaliser sa sortie."""
    data = bytearray()
    errors = []
    with subprocess.Popen(
        argv,
        shell=False,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as process:

        def drain():
            try:
                while chunk := process.stdout.read1(65536):
                    if len(data) + len(chunk) > collect.LIMIT:
                        errors.append("Réponse SSH trop volumineuse.")
                        process.kill()
                        return
                    data.extend(chunk)
            except OSError:
                errors.append("Lecture SSH impossible.")

        reader = Thread(target=drain, daemon=True)
        reader.start()
        try:
            with process.stdin as stream:
                stream.write(script)
            process.wait(timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise ValueError("Délai de collecte SSH dépassé.") from None
        except OSError:
            process.kill()
            process.wait()
            raise ValueError("Connexion SSH interrompue.") from None
        finally:
            reader.join()
        if errors:
            raise ValueError(errors[0])
        vendors.check(process.returncode == 0, "Connexion SSH ou clé hôte refusée.")
    try:
        return data.decode("utf-8-sig")
    except UnicodeError:
        raise ValueError("Sortie SSH non UTF-8.") from None


def _status(text, serial, vdom):
    def one(pattern):
        values = re.findall(pattern, text, flags=re.MULTILINE)
        vendors.check(len(values) == 1, "Identité FortiGate indisponible ou ambiguë.")
        return values[0]

    version = one(
        r"^[ \t]*Version:[ \t]+FortiGate[^\r\n]*? (v[0-9]+\.[0-9]+\.[0-9]+),build[0-9]+"
    )
    vendors.check(
        one(r"^[ \t]*Serial-Number:[ \t]+([a-zA-Z0-9-]+)[ \t]*\r?$") == serial,
        "Le numéro de série FortiGate ne correspond pas à la cible.",
    )
    vendors.check(
        one(r"^[ \t]*Current virtual domain:[ \t]+([a-zA-Z0-9_.-]+)[ \t]*\r?$") == vdom,
        "Le VDOM de la session SSH diffère de l’inventaire.",
    )
    return version


def _policy(text, device):
    if re.search(
        r"--More--|Command fail|Unknown action|parse error|[\x00\x1b]",
        text,
        re.IGNORECASE,
    ):
        raise ValueError("Sortie de politique FortiGate interrompue.")
    blocks = re.findall(
        r"^[ \t]*config firewall policy[ \t]*\r?\n.*?^[ \t]*end[ \t]*\r?$",
        text,
        flags=re.MULTILINE | re.DOTALL,
    )
    vendors.check(
        len(blocks) == 1, "Bloc de politique FortiGate introuvable ou ambigu."
    )
    return vendors.parse("fortigate", blocks[0], device)


def run(database, account, device_id, action, user, key, known_hosts, serial, revision):
    """Résoudre une cible enregistrée, autoriser le relevé et soumettre le résultat."""
    from equipment import list_all

    vendors.check(action in _SCRIPT)
    vendors.check(type(revision) is int and revision > 0, "Révision cible invalide.")
    vendors.check(
        isinstance(serial, str) and re.fullmatch(r"[a-zA-Z0-9-]{1,64}", serial)
    )
    actor = identity.username(account)
    uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        db.row_factory = sqlite3.Row
        if not (
            actor.startswith("svc-")
            and db.execute("SELECT 1 FROM instance WHERE mode='server'").fetchone()
            and db.execute(
                "SELECT 1 FROM accounts WHERE name=? AND role='editor' AND provider='local'",
                (actor,),
            ).fetchone()
        ):
            raise PermissionError("Compte de collecte non autorisé.")
        matching = [
            d for d in list_all(db) if d["id"] == device_id and not d["archived"]
        ]
    vendors.check(len(matching) == 1, "Équipement actif introuvable.")
    device = matching[0]
    vendors.check(device["revision"] == revision, "Révision d’équipement obsolète.")
    vendors.check(
        device["technology"] == "fortinet-fortigate" and device["transport"] == "ssh",
        "Le profil SSH FortiGate est requis.",
    )
    context = device.get("context")
    if isinstance(context, dict):
        vendors.fields(context, "", "vdom")
        context = context.get("vdom")
    vdom = context or "root"
    vendors.check(isinstance(vdom, str) and re.fullmatch(r"[a-zA-Z0-9_.-]{1,63}", vdom))
    raw = _read(_argv(device, user, key, known_hosts), _SCRIPT[action])
    version = _status(raw, serial, vdom)
    if action == "status":
        return {
            "status": "ok",
            "device": device_id,
            "version": version,
            "equipment_revision": revision,
        }
    rows = _policy(raw, device_id)
    return collect.submit_rows(
        database,
        account,
        "SSH FortiGate",
        device_id,
        rows,
        vdom=vdom,
        equipment_revision=revision,
        equipment_transport="ssh",
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("db", "account", "device", "user", "key", "known-hosts", "serial"):
        parser.add_argument("--" + key, required=True)
    parser.add_argument("--action", choices=_SCRIPT, default="status")
    parser.add_argument("--revision", type=int, required=True)
    args = parser.parse_args()
    try:
        result = run(
            args.db,
            args.account,
            args.device,
            args.action,
            args.user,
            args.key,
            args.known_hosts,
            args.serial,
            args.revision,
        )
    except OSError, sqlite3.Error:
        parser.exit(1, "Fichier, inventaire ou accès SSH indisponible.\n")
    except ValueError as exc:
        parser.exit(1, f"{exc}\n")
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
