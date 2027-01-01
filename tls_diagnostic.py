# SPDX-License-Identifier: GPL-3.0-only
"""Exploiter des relevés TLS horodatés sans déduire une négociation d'un profil."""

import json
from datetime import UTC, datetime, timedelta

import engine
import tls_events

MAX_AGE = timedelta(minutes=5)
EXPIRY_WARNING_WINDOW = timedelta(days=30)
VALIDATION = ("strict", "ignore", "unknown")
HANDSHAKES = ("success", "failed", "unknown")
FIELDS = {
    "device",
    "virtual",
    "vip",
    "port",
    "member",
    "member_port",
    "sni",
    "observed_at",
    "client",
    "server",
    "src",
    "src_port",
}
LEG_FIELDS = {"enabled", "profile", "sni", "cert", "expires_at", "validation"}


def _object(row, required, optional=()):
    if not isinstance(row, dict) or not required <= row.keys() <= required | set(
        optional
    ):
        raise ValueError("Champs du relevé TLS invalides.")


def _utc(value):
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise ValueError("Horodatage TLS avec fuseau obligatoire.")
    try:
        return value.astimezone(UTC)
    except OverflowError:
        raise ValueError("Horodatage TLS hors limites.") from None


def _date(value, field):
    return _utc(datetime.fromisoformat(engine._label(value, field))).isoformat(
        timespec="microseconds"
    )


def _leg(row):
    _object(row, LEG_FIELDS, ("handshake", "alert"))
    enabled = row["enabled"]
    if enabled is not None and type(enabled) is not bool:
        raise ValueError("Activation TLS invalide.")
    handshake = engine._choice(row.get("handshake", "unknown"), HANDSHAKES, "handshake")
    alert = engine._label(row.get("alert", ""), "alert", allow_empty=True)
    if (enabled is False and handshake != "unknown") or (
        alert and handshake != "failed"
    ):
        raise ValueError("Observation de négociation incompatible avec le relevé TLS.")
    return {
        "enabled": enabled,
        "profile": engine._label(row["profile"], "profile", allow_empty=True),
        "sni": engine._label(row["sni"], "sni", allow_empty=True).lower(),
        "cert": engine._label(row["cert"], "cert", allow_empty=True),
        "expires_at": _date(row["expires_at"], "expires_at")
        if row["expires_at"] != ""
        else "",
        "validation": engine._choice(row["validation"], VALIDATION, "validation"),
        "handshake": handshake,
        "alert": alert,
    }


def normalize(raw):
    """Valider les deux segments d'un relevé lié à un VIP et à un membre précis."""
    _object(raw, FIELDS)
    for key in ("port", "member_port"):
        if type(raw[key]) is not int or not 1 <= raw[key] <= 65535:
            raise ValueError("Port TLS invalide.")
    virtual = engine._label(raw["virtual"], "virtual")
    if (
        not virtual.startswith("/")
        or len(virtual.split("/")) < 3
        or "" in virtual[1:].split("/")
    ):
        raise ValueError("Chemin de serveur virtuel BIG-IP incomplet.")
    if not isinstance(raw["src"], str) or not all(
        isinstance(raw[side], dict) for side in ("client", "server")
    ):
        raise ValueError("Format des segments TLS invalide.")
    if str(raw["client"].get("sni", "")).lower().strip() not in (
        "",
        str(raw["sni"]).lower().strip(),
    ):
        raise ValueError("SNI client incohérent.")
    src = str(engine._flow_address(raw["src"], "src")) if raw["src"] else ""
    src_port = raw["src_port"]
    if (
        type(src_port) is not int
        or not 0 <= src_port <= 65535
        or bool(src) != bool(src_port)
    ):
        raise ValueError("Source et port client à fournir ensemble.")
    client, server = _leg(raw["client"]), _leg(raw["server"])
    if not src and any(leg["handshake"] != "unknown" for leg in (client, server)):
        raise ValueError("Une négociation nécessite le tuple client exact.")
    if client["handshake"] == "failed" and server["handshake"] != "unknown":
        raise ValueError("Chronologie TLS contradictoire.")
    return {
        "src": src,
        "src_port": src_port,
        "device": engine._label(raw["device"], "device"),
        "virtual": virtual,
        "vip": str(engine._flow_address(raw["vip"], "vip")),
        "port": raw["port"],
        "member": str(engine._flow_address(raw["member"], "member")),
        "member_port": raw["member_port"],
        "sni": engine._label(raw["sni"], "sni", allow_empty=True).lower(),
        "observed_at": _date(raw["observed_at"], "observed_at"),
        "client": client,
        "server": server,
    }


def save(db, version, raw):
    """Enregistrer une observation exacte dans la transaction de l'appelant."""
    if type(version) is not int or version < 1:
        raise ValueError("Version de relevé TLS invalide.")
    row = normalize(raw)
    if datetime.fromisoformat(row["observed_at"]) > datetime.now(UTC):
        raise ValueError("Observation TLS future.")
    db.execute("""CREATE TABLE IF NOT EXISTS tls_observations (
        version INTEGER NOT NULL,
        device TEXT NOT NULL,
        virtual TEXT NOT NULL,
        vip TEXT NOT NULL,
        port INTEGER NOT NULL,
        member TEXT NOT NULL,
        member_port INTEGER NOT NULL,
        sni TEXT NOT NULL,
        src TEXT NOT NULL,src_port INTEGER NOT NULL,payload TEXT NOT NULL,
        PRIMARY KEY(version,device,virtual,vip,port,member,member_port,sni,src,src_port)
    )""")
    changed = db.execute(
        """INSERT INTO tls_observations
           (version,device,virtual,vip,port,member,member_port,sni,src,src_port,payload)
           VALUES(?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(version,device,virtual,vip,port,member,member_port,sni,src,src_port)
           DO UPDATE SET payload=excluded.payload
           WHERE json_extract(excluded.payload,'$.observed_at')>=json_extract(tls_observations.payload,'$.observed_at')""",
        (
            version,
            row["device"],
            row["virtual"],
            row["vip"],
            row["port"],
            row["member"],
            row["member_port"],
            row["sni"],
            row["src"],
            row["src_port"],
            json.dumps(row, ensure_ascii=False, separators=(",", ":")),
        ),
    )
    if not changed.rowcount:
        raise ValueError("Observation TLS plus ancienne que le relevé existant.")
    return row


def read(db, version, sni=""):
    """Lire les relevés d'une version sans modifier la base."""
    if not db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='tls_observations'"
    ).fetchone():
        return []
    return [
        json.loads(row[0])
        for row in db.execute(
            """SELECT payload FROM tls_observations WHERE version=? AND sni=?
               ORDER BY device,virtual,vip,port,member,member_port,sni""",
            (version, sni),
        )
    ]


def _diagnose_leg(leg, now, fresh):
    remaining = None
    if fresh and leg["enabled"] is not False and leg["expires_at"]:
        remaining = datetime.fromisoformat(leg["expires_at"]) - now
    # L'échéance reste distincte de l'état de la négociation sur ce segment.
    expired = None if remaining is None else remaining <= timedelta(0)
    expires_soon = (
        None if remaining is None else timedelta(0) < remaining <= EXPIRY_WARNING_WINDOW
    )

    def report(status, message):
        return {
            **leg,
            "status": status,
            "message": message,
            "expired": expired,
            "expires_soon": expires_soon,
        }

    if not fresh:
        return report("unknown", "Relevé TLS obsolète ou daté dans le futur.")
    if leg["enabled"] is False:
        return report("skipped", "TLS désactivé sur ce segment lors du relevé.")
    if leg["handshake"] == "failed":
        if leg["alert"]:
            return report("blocked", "Échec de négociation TLS observé sur ce segment.")
        return report("unknown", "Échec signalé sans alerte TLS pour l'étayer.")
    if expired:
        return report("risk", "Certificat expiré. Aucun blocage TLS observé.")
    if leg["handshake"] == "success":
        return report("observed", "Négociation TLS réussie lors du relevé.")
    if leg["enabled"] is True and expired is False:
        return report("clear", "Échéance non dépassée. Négociation non observée.")
    return report("unknown", "Informations insuffisantes pour évaluer ce segment.")


def diagnose(raw, now=None):
    """Distinguer preuve de blocage, risque TLS et absence d'observation."""
    row = normalize(raw)
    now = datetime.now(UTC) if now is None else _utc(now)
    age = now - datetime.fromisoformat(row["observed_at"])
    fresh = timedelta(0) <= age <= MAX_AGE
    client = _diagnose_leg(row["client"], now, fresh)
    server = _diagnose_leg(row["server"], now, fresh)
    if client["status"] == "blocked":
        server.update(
            status="skipped",
            message="Segment non atteint dans cette séquence.",
            expires_soon=None,
        )
    statuses = {client["status"], server["status"]}
    blocked_at = ""
    if "blocked" in statuses:
        status = "blocked"
        blocked_at = "client" if client["status"] == "blocked" else "server"
        message = "Un échec de négociation TLS a été observé."
    elif "risk" in statuses:
        status, message = "risk", "Un certificat expiré a été relevé."
    elif client["expires_soon"] or server["expires_soon"]:
        status, message = "risk", "Un certificat arrive bientôt à échéance."
    elif "unknown" in statuses or statuses == {"skipped"}:
        status, message = "unknown", "Le comportement TLS n’est pas établi."
    elif "observed" in statuses:
        status, message = (
            "observed",
            "La négociation TLS a été observée sur au moins un segment.",
        )
    else:
        status, message = (
            "unknown",
            "Les certificats ne suffisent pas à établir une négociation TLS.",
        )
    return {
        "client": client,
        "server": server,
        "virtual": row["virtual"],
        "member": row["member"],
        "member_port": row["member_port"],
        "status": status,
        "blocked_at": blocked_at,
        "message": message,
        "observed_at": row["observed_at"],
    }


def demo(sni, now):
    """Deux séquences artificielles liées exclusivement à la maquette."""
    if sni not in ("backend.test", "vip.test"):
        return []
    front = sni == "vip.test"

    def segment(profile, name, expired, state):
        return {
            "enabled": True,
            "profile": "/Common/" + profile,
            "sni": name,
            "cert": name + ".crt",
            "expires_at": (now + timedelta(days=-3 if expired else 45)).isoformat(),
            "validation": "strict",
            "handshake": state,
            "alert": "certificate_expired" if state == "failed" else "",
        }

    return [
        {
            "device": "ADC-01",
            "virtual": "/Common/web",
            "vip": "192.0.2.200",
            "port": 443,
            "member": "10.91.0.8",
            "member_port": 8443,
            "sni": sni,
            "src": "10.90.0.5",
            "src_port": 51234,
            "observed_at": now.isoformat(),
            "client": segment(
                "web-client", sni, front, "failed" if front else "success"
            ),
            "server": segment(
                "web-server",
                "app.internal.test",
                not front,
                "unknown" if front else "failed",
            ),
        }
    ]


def attach(db, version, paths, sni, *, sample=False, topology=None, reference=""):
    """Corréler sur le tuple vu par le BIG-IP après les éventuels NAT amont."""
    now = datetime.now(UTC)
    sni = engine._label(sni, "sni", allow_empty=True).lower()
    hops = [
        h
        for path in paths
        for h in path["hops"]
        if h.get("virtual") and h["input"]["proto"] == "tcp"
    ]
    if not isinstance(reference, str) or len(reference) > 96:
        raise ValueError("Référence TLS invalide.")
    if not hops and not reference:
        return
    events = [] if sample or not topology else tls_events.recent(db, version, topology)
    if reference:
        events = [e for e in events if e["reference"] == reference]
    by_flow = {}
    for e in events:
        if e["side"]:
            by_flow.setdefault(
                (e["device"], e["src"], e["src_port"], e["dst"], e["port"]), []
            ).append(e)
    matched = False
    records = demo(sni, now) if sample else read(db, version, sni)
    index = {
        (
            r["device"],
            r["virtual"],
            r["vip"],
            r["port"],
            r["member"],
            r["member_port"],
            r["src"],
            r["src_port"],
        ): r
        for r in records
    }
    for hop in hops:
        vip = hop["virtual"]
        member = vip.get("member")
        flow = hop["input"]
        candidates = [
            e
            for e in by_flow.get(
                (
                    hop["device"],
                    flow["src"],
                    flow["src_port"],
                    flow["dst"],
                    flow["port"],
                ),
                (),
            )
            if (
                e["side"] == "client"
                or (
                    member
                    and (e["member"], e["member_port"], e["member_rd"])
                    == (
                        member["ip"],
                        member["port"],
                        member.get("route_domain", e["dst_rd"]),
                    )
                )
            )
        ]
        if candidates:
            matched = True
            hop["tls"] = _automatic(candidates, vip["id"], sni)
            continue
        if not member or reference:
            continue
        name = vip["id"] if not sample else "/Common/" + vip["id"]
        flow = hop["input"]
        key = (
            hop["device"],
            name,
            vip["vip"],
            flow["port"],
            member["ip"],
            member["port"],
        )
        exact = index.get((*key, flow["src"], flow["src_port"]))
        general = index.get((*key, "", 0))
        row = exact or general
        if (
            exact
            and general
            and not timedelta(0)
            <= now - datetime.fromisoformat(exact["observed_at"])
            <= MAX_AGE
        ):
            row = general
        if row:
            hop["tls"] = {
                **diagnose(row, now),
                "source": "demo" if sample else "snapshot",
            }
            if sample:
                side = hop["tls"]["blocked_at"]
                hop["tls"]["event"] = {
                    "side": side,
                    "code": "certificate_expired",
                    "reason": "Certificat expiré",
                    "observed_at": row["observed_at"],
                    "reference": "DEMO-" + side,
                    "ambiguous": False,
                }
    if reference and not matched:
        raise ValueError(
            "Alerte TLS expirée ou incompatible avec ce chemin. Actualisez les alertes."
        )


def _automatic(candidates, virtual, sni):
    """Le tuple est observé. Un message LTM ne donne ni certificat ni SNI."""
    item = candidates[0]
    ambiguous = len(candidates) > 1 or bool(sni)
    side = "" if ambiguous else item["side"]
    reason = (
        item["reason"]
        if side
        else ("SNI non journalisé" if sni else "Plusieurs événements possibles")
    )
    event = {
        "side": side,
        "code": item["code"],
        "reason": reason,
        "ambiguous": ambiguous,
        "observed_at": item["observed_at"] if side else "",
        "reference": item["reference"] if side else "",
    }

    def leg(key):
        failed = side == key
        return {
            "enabled": None,
            "profile": "",
            "sni": "",
            "validation": "unknown",
            "cert": "",
            "expires_at": "",
            "expired": None,
            "expires_soon": None,
            "alert": item["code"] if failed else "",
            "handshake": "failed" if failed else "unknown",
            "status": "blocked" if failed else "unknown",
            "message": reason if failed else "Négociation non documentée.",
        }

    return {
        "client": leg("client"),
        "server": leg("server"),
        "virtual": virtual,
        "source": "automatic",
        "event": event,
        "member": item["member"] if side else "",
        "member_port": item["member_port"] if side else 0,
        "status": "blocked" if side else "unknown",
        "blocked_at": side,
        "observed_at": event["observed_at"],
        "message": "Échec TLS sur ce flux TCP · SNI non journalisé"
        if side
        else reason + " · consultez les alertes TLS",
    }
