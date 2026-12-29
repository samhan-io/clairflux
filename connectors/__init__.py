# SPDX-License-Identifier: GPL-3.0-only
"""Transport dédié à une seule origine configurée par l'opérateur."""

import re
import ssl
import time
from contextlib import closing
from http.client import HTTPSConnection
from http.cookiejar import CookieJar
from urllib.parse import urlsplit
from urllib.request import Request

import engine

from . import (
    azure,
    checkpoint,
    fortigate,
    fortimanager,
    ios,
    meraki,
    panos,
    stormshield,
)

DRIVERS = {
    "fortimanager": fortimanager,
    "ios": ios,
    "meraki": meraki,
    "azure": azure,
    "checkpoint": checkpoint,
    "fortigate": fortigate,
    "panos": panos,
    "stormshield": stormshield,
}


class Client:
    """Une collecte par instance. Ni redirection ni reprise automatique d'un POST."""

    def __init__(self, origin, device, secret, username="", ca_file=None):
        url = urlsplit(origin)
        if (
            url.scheme != "https"
            or not url.hostname
            or url.username is not None
            or url.port == 0
            or origin != f"https://{url.netloc}"
            or not re.fullmatch(r"[a-zA-Z0-9.\[\]:_-]+", url.netloc)
        ):
            raise ValueError("Origine HTTPS sans chemin attendue.")
        if not secret or not secret.isprintable():
            raise ValueError("Secret absent ou invalide.")
        self.origin = origin
        self.host = url.hostname
        self.port = url.port or 443
        self.ca_file = ca_file
        self.device = engine._label(device, "device")
        self.username = username
        self.secret = secret
        self.tls = ssl.create_default_context(cafile=ca_file)
        self.cookies = CookieJar()
        self.remaining = 64 * 1024 * 1024
        self.deadline = time.monotonic() + 180
        self.calls = 0

    def request(self, method, path, headers=None, body=None):
        if (
            method not in ("GET", "POST")
            or not path.startswith("/")
            or path.startswith("//")
            or "#" in path
            or "\\" in path
        ):
            raise ValueError("Requête non valide.")
        self.calls += 1
        left = self.deadline - time.monotonic()
        if self.calls > 512 or left <= 0:
            raise ValueError("Limite de collecte atteinte.")
        req = Request(
            self.origin + path, method=method, headers=headers or {}, data=body
        )
        self.cookies.add_cookie_header(req)
        with closing(
            HTTPSConnection(
                self.host, self.port, timeout=min(15, left), context=self.tls
            )
        ) as conn:
            conn.request(method, path, headers=dict(req.header_items()), body=body)
            with conn.getresponse() as response:
                if (
                    response.status != 200
                    or response.getheader("Content-Encoding", "identity") != "identity"
                ):
                    raise ValueError(f"Réponse HTTPS non acceptée ({response.status}).")
                self.cookies.extract_cookies(response, req)
                length = response.getheader("Content-Length")
                raw = response.read(min(self.remaining, 16 * 1024 * 1024) + 1)
                self.remaining -= len(raw)
                if (
                    self.remaining < 0
                    or len(raw) > 16 * 1024 * 1024
                    or (length is not None and int(length) != len(raw))
                ):
                    raise ValueError("Réponse trop grande ou incomplète.")
                return raw


def fetch(kind, client, options):
    if not isinstance(options, dict) or kind not in DRIVERS:
        raise ValueError("Options invalides.")
    rows = engine.normalize(DRIVERS[kind].fetch(client, options))
    if not rows or any(row["device"] != client.device for row in rows):
        raise ValueError("Politique vide ou équipement incohérent.")
    return rows
