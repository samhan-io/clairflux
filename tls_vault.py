# SPDX-License-Identifier: GPL-3.0-only
"""Coffre des jetons iControl, indépendant des sauvegardes SQLite."""

import base64
import json
import os
import stat
from pathlib import Path
from tempfile import NamedTemporaryFile
from threading import Lock

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_creation = Lock()


def _private(path, *, directory):
    info = path.lstat()
    if not (stat.S_ISDIR if directory else stat.S_ISREG)(info.st_mode):
        raise ValueError
    if os.name == "nt":
        if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError
    elif info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError


def _publish(folder, key):
    """Ne publier que la clé complète, sans remplacer celle d'un autre processus."""
    with NamedTemporaryFile(dir=folder, suffix=".key", delete_on_close=False) as tmp:
        tmp.write(AESGCM.generate_key(bit_length=256))
        tmp.flush()
        os.fsync(tmp.fileno())
        tmp.close()
        try:
            if os.name == "nt":
                # Sous Windows rename refuse de remplacer un fichier existant.
                os.rename(tmp.name, key)
            else:
                os.link(tmp.name, key)
        except FileExistsError, PermissionError:
            # Un autre processus peut déjà avoir ouvert la clé sous Windows.
            if not key.exists():
                raise


def _key(path, *, create):
    database = Path(path).resolve()
    folder = database.with_name(database.name + ".tls-vault")
    key = folder / "master.key"
    try:
        with _creation:
            if create:
                # Python 3.14 applique aussi une ACL spécifique à 0700 sous Windows.
                folder.mkdir(mode=0o700, exist_ok=True)
            _private(folder, directory=True)
            if create and not key.exists():
                _publish(folder, key)
        _private(key, directory=False)
        with key.open("rb") as stream:
            value = stream.read(33)
        if len(value) != 32:
            raise ValueError
        return AESGCM(value)
    except OSError, ValueError:
        raise ValueError("Clé locale de collecte TLS indisponible.") from None


def _context(device, origin):
    return json.dumps(["clairflux-tls-v1", device, origin]).encode("ascii")


def seal(path, device, origin, token):
    """Lier le secret à la fiche et à l'origine HTTPS approuvée."""
    if (
        not isinstance(token, str)
        or not 1 <= len(token) <= 4096
        or not token.isascii()
        or not token.isprintable()
        or " " in token
    ):
        raise ValueError("Jeton de collecte TLS invalide.")
    nonce = os.urandom(12)
    data = _key(path, create=True).encrypt(
        nonce, token.encode("ascii"), _context(device, origin)
    )
    return "v1." + base64.b64encode(nonce + data).decode("ascii")


def unseal(path, device, origin, sealed):
    """Refuser les jetons altérés ou déplacés sans recréer de clé à la lecture."""
    try:
        if (
            not isinstance(sealed, str)
            or not sealed.startswith("v1.")
            or len(sealed) > 5503
        ):
            raise ValueError
        raw = base64.b64decode(sealed[3:], validate=True)
        if not 29 <= len(raw) <= 4124:
            raise ValueError
        return (
            _key(path, create=False)
            .decrypt(raw[:12], raw[12:], _context(device, origin))
            .decode("ascii")
        )
    except InvalidTag, ValueError:
        raise ValueError("Jeton de collecte TLS inaccessible.") from None
