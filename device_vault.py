# SPDX-License-Identifier: GPL-3.0-only
"""Coffre des identifiants API enregistrés sur une fiche équipement."""

import base64
import json
import os

from cryptography.exceptions import InvalidTag

from tls_vault import _key

_PREFIX = "device-v1."
_TOKEN_KINDS = {"bigip", "fortigate", "panos"}
_MAX_USER = 128
_MAX_SECRET = 4096
_NONCE_LENGTH = 12
# Les caractères UTF-8 occupent au plus quatre octets dans le document JSON.
_MAX_BYTES = 4 * (_MAX_USER + _MAX_SECRET) + 32 + _NONCE_LENGTH + 16
_MAX_ENCODED = len(_PREFIX) + 4 * ((_MAX_BYTES + 2) // 3)


def _context(device, origin, revision, kind):
    if (
        not isinstance(kind, str)
        or (kind not in _TOKEN_KINDS and kind != "stormshield")
        or not isinstance(device, str)
        or not device
        or not isinstance(origin, str)
        or not origin.startswith("https://")
        or type(revision) is not int
        or revision < 1
    ):
        raise ValueError("Contexte du coffre équipement invalide.")
    return json.dumps(
        ["clairflux-device-v1", device, origin, revision, kind],
        separators=(",", ":"),
    ).encode("ascii")


def _credentials(kind, username, secret):
    if (
        not isinstance(username, str)
        or not isinstance(secret, str)
        or not 1 <= len(secret) <= _MAX_SECRET
        or not secret.isprintable()
    ):
        raise ValueError("Identifiants de collecte invalides.")
    if kind == "stormshield":
        if (
            not 1 <= len(username) <= _MAX_USER
            or username != username.strip()
            or not username.isprintable()
        ):
            raise ValueError("Stormshield exige un nom d’utilisateur valide.")
    elif username or not secret.isascii() or " " in secret:
        raise ValueError("Jeton API invalide.")
    return username, secret


def seal(path, device, origin, revision, kind, username, secret):
    """Chiffrer les identifiants et authentifier leur rattachement à la fiche."""
    context = _context(device, origin, revision, kind)
    encoded = json.dumps(
        _credentials(kind, username, secret), ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    nonce = os.urandom(_NONCE_LENGTH)
    try:
        encrypted = _key(path, create=True).encrypt(nonce, encoded, context)
    except ValueError:
        raise ValueError("Clé locale du coffre équipement indisponible.") from None
    return _PREFIX + base64.b64encode(nonce + encrypted).decode("ascii")


def unseal(path, device, origin, revision, kind, sealed):
    """Vérifier le rattachement avant de rendre les identifiants à l'appelant."""
    try:
        if (
            not isinstance(sealed, str)
            or not sealed.startswith(_PREFIX)
            or len(sealed) > _MAX_ENCODED
        ):
            raise ValueError
        raw = base64.b64decode(sealed[len(_PREFIX) :], validate=True)
        if not _NONCE_LENGTH + 16 < len(raw) <= _MAX_BYTES:
            raise ValueError
        context = _context(device, origin, revision, kind)
        plain = _key(path, create=False).decrypt(
            raw[:_NONCE_LENGTH], raw[_NONCE_LENGTH:], context
        )
        pair = json.loads(plain.decode("utf-8"))
        if not isinstance(pair, list) or len(pair) != 2:
            raise ValueError
        return _credentials(kind, *pair)
    except InvalidTag, RecursionError, ValueError:
        raise ValueError("Identifiants de collecte inaccessibles.") from None
