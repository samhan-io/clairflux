# SPDX-License-Identifier: GPL-3.0-only
"""Comptes préautorisés, validation LDAPS et sessions révocables côté serveur."""

import hashlib
import logging
import os
import re
import secrets
import ssl
import time

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from ldap3 import NONE, Connection, Server, Tls
from ldap3.core.exceptions import LDAPException

logger = logging.getLogger(__name__)
ROLES = ("viewer", "editor", "reviewer", "inventory_manager", "admin")


# Les droits de modification du registre ne confèrent aucun droit de décision.
def permissions(role):
    return {
        "equipment_read": role in ROLES,
        "equipment_write": role in ("inventory_manager", "admin"),
        "propose": role in ("editor", "admin", "demo"),
        "decide": role in ("reviewer", "admin", "demo"),
    }


PASSWORDS = PasswordHasher()
DUMMY = PASSWORDS.hash(secrets.token_hex(32))


def init(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS accounts (
            name TEXT PRIMARY KEY, role TEXT NOT NULL, provider TEXT NOT NULL, password TEXT);
        CREATE TABLE IF NOT EXISTS account_generations (
            name TEXT PRIMARY KEY, generation INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions (
            digest TEXT PRIMARY KEY, account TEXT NOT NULL, expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS attempts (account TEXT, stamp INTEGER);
        CREATE INDEX IF NOT EXISTS attempts_time ON attempts(stamp);
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY, stamp TEXT DEFAULT CURRENT_TIMESTAMP,
            actor TEXT NOT NULL, action TEXT NOT NULL, subject TEXT NOT NULL);
    """)


def event(db, actor, action, subject=""):
    db.execute(
        "INSERT INTO events(actor,action,subject) VALUES(?,?,?)",
        (actor, action, str(subject)),
    )
    logger.info("actor=%s action=%s subject=%s", actor, action, subject)


def username(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}", value
    ):
        raise ValueError("Identifiant invalide.")
    return value.lower()


def provision(db, name, role, provider="local", password=None):
    """Le changement de rôle ou de mot de passe révoque toutes les sessions."""
    name = username(name)
    if role not in (*ROLES, "disabled") or provider not in ("local", "ldap"):
        raise ValueError("Rôle ou fournisseur invalide.")
    digest = None
    if role != "disabled" and provider == "local":
        if (
            not isinstance(password, str)
            or not 15 <= len(password) <= 256
            or not password.strip()
        ):
            raise ValueError("Mot de passe requis, entre 15 et 256 caractères.")
        digest = PASSWORDS.hash(password)
    db.execute(
        "INSERT OR REPLACE INTO accounts VALUES(?,?,?,?)",
        (name, role, provider, digest),
    )
    db.execute("DELETE FROM sessions WHERE account=?", (name,))
    # Un compte LDAP désactivé puis réactivé peut retrouver exactement les
    # mêmes attributs pendant un bind. Invalider aussi les connexions en cours.
    db.execute(
        """INSERT INTO account_generations VALUES(?,1)
           ON CONFLICT(name) DO UPDATE SET generation=generation+1""",
        (name,),
    )
    event(db, "console", "account-" + role, name)


def ldap_bind(name, password):
    """L'identité est un DN fixe ou un UPN AD. Aucune recherche anonyme."""
    host = os.environ.get("LDAP_HOST", "")
    pattern = os.environ.get("LDAP_IDENTITY", "")
    if not re.fullmatch(r"[A-Za-z0-9.-]+", host) or pattern.count("{user}") != 1:
        return False
    try:
        tls = Tls(
            validate=ssl.CERT_REQUIRED,
            ca_certs_file=os.getenv("LDAP_CA") or None,
            version=ssl.PROTOCOL_TLS_CLIENT,
            sni=host,
        )
        server = Server(
            host, port=636, use_ssl=True, tls=tls, get_info=NONE, connect_timeout=4
        )
        conn = Connection(
            server,
            user=pattern.replace("{user}", username(name)),
            password=password,
            auto_referrals=False,
            receive_timeout=5,
            read_only=True,
        )
        try:
            return conn.bind() is True
        finally:
            conn.unbind()
    except (LDAPException, OSError, ValueError, UnicodeError) as exc:
        logger.warning("LDAPS indisponible (%s)", type(exc).__name__)
        return False


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def collector(account):
    """Un éditeur de collecte local ne dispose pas de session Web."""
    return (
        account["name"].startswith("svc-")
        and account["provider"] == "local"
        and account["role"] == "editor"
    )


def _interactive(account):
    """Appliquer la même règle à la connexion et aux anciens cookies."""
    return account is not None and account["role"] in ROLES and not collector(account)


def session(db, token):
    account = db.execute(
        """SELECT name,role,provider FROM sessions JOIN accounts ON account=name
        WHERE digest=? AND expires>?""",
        (digest(token), time.time()),
    ).fetchone()
    if _interactive(account):
        return account["name"], account["role"]
    return None


def _interactive_account(db, name):
    """Suivre le reprovisionnement du compte pendant la vérification externe."""
    account = db.execute(
        """SELECT accounts.*, generation FROM accounts
           LEFT JOIN account_generations USING(name) WHERE name=?""",
        (name,),
    ).fetchone()
    return account if _interactive(account) else None


def login(db, data):
    """Réserver une tentative avant le bind pour inclure les requêtes simultanées."""
    name = username(data["username"])
    password = data["password"]
    now = int(time.time())
    db.execute("BEGIN IMMEDIATE")
    db.execute("DELETE FROM attempts WHERE stamp<?", (now - 300,))
    db.execute("DELETE FROM sessions WHERE expires<=?", (now,))
    count, total = db.execute(
        "SELECT SUM(account=?),COUNT(*) FROM attempts", (name,)
    ).fetchone()
    if (count or 0) >= 6 or total >= 100:
        db.commit()
        return None, 429
    cursor = db.execute("INSERT INTO attempts VALUES(?,?)", (name, now))
    account = _interactive_account(db, name)
    db.commit()
    valid = False
    if (
        isinstance(password, str)
        and 1 <= len(password) <= 256
        and password.strip()
        and "\0" not in password
    ):
        if account and account["provider"] == "ldap" and account["role"] in ROLES:
            valid = ldap_bind(name, password)
        else:
            try:
                valid = PASSWORDS.verify(
                    (account and account["password"]) or DUMMY, password
                )
            except VerificationError:
                pass
    db.execute("BEGIN IMMEDIATE")
    if not valid or not account or account != _interactive_account(db, name):
        event(db, name, "login-failed")
        db.commit()
        return None, 401
    db.execute("DELETE FROM attempts WHERE rowid=?", (cursor.lastrowid,))
    token = secrets.token_urlsafe(32)
    db.execute("INSERT INTO sessions VALUES(?,?,?)", (digest(token), name, now + 3600))
    event(db, name, "login")
    db.commit()
    return token, 200
