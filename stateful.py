# SPDX-License-Identifier: GPL-3.0-only
"""Corréler les relevés de session avec les sauts du retour simulé.

Les libellés de constructeur et de mode HA sont descriptifs. Une synchronisation
active ne prouve pas la réplication d'une session donnée. Seul un refus observé
dans le sens retour, sur le membre traversé, peut établir un blocage.
"""

from collections import defaultdict
from datetime import UTC, datetime, timedelta

import engine

MAX_CLUSTERS = 256
MAX_MEMBERS = 64
MAX_OBSERVATIONS = 2000
MAX_AGE = timedelta(minutes=5)
SYNC = {"sync_up", "sync_down", "sync_disabled"}
HEALTH = {"cluster_healthy", "cluster_degraded", "cluster_down"}
CONFIG = {"config_synced", "config_diverged", "config_sync_disabled"}
EVENTS = {"session", "deny", "session_missing", "replicated"}


def _object(row, required, optional=()):
    if (
        not isinstance(row, dict)
        or not required <= row.keys()
        or row.keys() - required - set(optional)
    ):
        raise ValueError("Champs du relevé de session ou du groupe HA invalides.")


def _rows(rows, limit):
    if not isinstance(rows, list) or len(rows) > limit:
        raise ValueError(f"Liste attendue, limitée à {limit} entrées.")
    return rows


def _instant(value):
    if isinstance(value, str):
        value = datetime.fromisoformat(engine._label(value, "observed_at"))
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise ValueError("Horodatage de session avec fuseau obligatoire.")
    try:
        return value.astimezone(UTC)
    except OverflowError:
        raise ValueError("Date de session hors limites.") from None


def _flow(value):
    _object(value, {"src", "dst", "proto", "port", "src_port"})
    src = engine._flow_address(value["src"], "src")
    dst = engine._flow_address(value["dst"], "dst")
    if src.version != dst.version:
        raise ValueError("Familles d’adresses de session différentes.")
    for name in ("port", "src_port"):
        if type(value[name]) is not int or not 1 <= value[name] <= 65535:
            raise ValueError("Deux ports entiers sont nécessaires à la corrélation.")
    return {
        **value,
        "src": str(src),
        "dst": str(dst),
        "proto": engine._choice(value["proto"], ("tcp", "udp"), "proto"),
    }


def normalize(raw, devices):
    """Valider des groupes HA disjoints et des observations liées aux appareils."""
    _object(raw, set(), {"clusters", "observations"})
    known = set(devices)
    clusters = []
    ids = set()
    membership = {}
    for row in _rows(raw.get("clusters", []), MAX_CLUSTERS):
        _object(row, {"id", "vendor", "mode", "members"})
        cluster = {k: engine._label(row[k], k) for k in ("id", "vendor", "mode")}
        if cluster["id"] in ids:
            raise ValueError("Identifiant de groupe HA dupliqué.")
        ids.add(cluster["id"])
        members = [
            engine._label(m, "members") for m in _rows(row["members"], MAX_MEMBERS)
        ]
        if len(members) < 2:
            raise ValueError("Deux membres HA au minimum sont requis.")
        for member in members:
            if member not in known or member in membership:
                raise ValueError("Membre HA absent ou déclaré plusieurs fois.")
            membership[member] = cluster["id"]
        clusters.append({**cluster, "members": members})

    observations = []
    for row in _rows(raw.get("observations", []), MAX_OBSERVATIONS):
        required = {"device", "kind", "observed_at"}
        _object(row, required, {"flow", "peer", "ref"})
        kind = engine._choice(
            row["kind"], sorted(SYNC | HEALTH | CONFIG | EVENTS), "kind"
        )
        device = engine._label(row["device"], "device")
        if device not in known:
            raise ValueError("Équipement de session inconnu.")
        if kind in EVENTS:
            required.add("flow")
        if kind in HEALTH and device not in membership:
            raise ValueError("État de cluster sans groupe HA déclaré.")
        if kind in SYNC or kind in CONFIG or kind == "replicated":
            required.add("peer")
        _object(row, required, {"ref"})
        event = {
            "device": device,
            "kind": kind,
            "observed_at": _instant(
                engine._label(row["observed_at"], "observed_at")
            ).isoformat(),
        }
        if "flow" in row:
            event["flow"] = _flow(row["flow"])
        if "peer" in row:
            peer = engine._label(row["peer"], "peer")
            if (
                device == peer
                or device not in membership
                or membership.get(peer) != membership[device]
            ):
                raise ValueError("Pair HA absent, identique ou hors groupe.")
            event["peer"] = peer
        if "ref" in row:
            event["ref"] = engine._label(row["ref"], "ref")
        observations.append(event)
    return {"clusters": clusters, "observations": observations}


def _tuple(flow):
    return flow["src"], flow["src_port"], flow["dst"], flow["port"], flow["proto"]


def _reverse(key):
    return key[2], key[3], key[0], key[1], key[4]


def _context(rows):
    """Conserver un état récent explicite, sans arbitrer des relevés divergents."""
    if len({(r["kind"], r.get("peer")) for r in rows}) > 1:
        return {"kind": "conflict"}
    row = max(rows, key=lambda r: _instant(r["observed_at"]))
    return {k: row[k] for k in ("kind", "observed_at", "ref", "peer") if k in row}


def _check(hop, by_output, groups, events, clusters):
    device = hop["device"]
    incoming = _tuple(hop["input"])

    sync = {}
    health = [r for r in events.get(device, ()) if r["kind"] in HEALTH]
    config = []

    def result(status, message, event=None):
        check = {"device": device, "status": status, "message": message}
        if device in clusters:
            cluster = clusters[device]
            check.update(cluster=cluster["id"], mode=cluster["mode"])
        # Le contexte HA n'est jamais une preuve de session ou de refus.
        if health:
            check["cluster_health"] = _context(health)
        if config:
            check["config_sync"] = _context(config)
        if len(sync) == 1:
            row = next(iter(sync.values()))
            check.update(
                sync=row["kind"], sync_peer=row["peer"], sync_at=row["observed_at"]
            )
            if event is None:
                event = row
        if event:
            for field in ("ref", "observed_at", "kind", "peer"):
                if field in event:
                    check[field] = event[field]
        return check

    if None in incoming:
        return result("unknown", "Port manquant pour identifier la session.")
    # Un pair ne fournit que la correspondance avant/après traduction.
    # Les preuves de présence doivent provenir du membre de retour lui-même.
    aliases = {incoming, _reverse(incoming)}
    peers = set()
    for source in by_output.get(_reverse(incoming), ()):
        origin = source["device"]
        if origin != device:
            if origin not in groups.get(device, ()):
                continue
            peers.add(origin)
        original = _tuple(source["input"])
        if None not in original:
            aliases.update((original, _reverse(original)))

    evidence = {}
    for row in events.get(device, ()):
        kind = row["kind"]
        if kind in HEALTH:
            continue
        if kind in CONFIG:
            if row["peer"] in peers:
                config.append(row)
            continue
        if kind in SYNC:
            if row["peer"] in peers:
                sync[kind] = row
            continue
        key = _tuple(row["flow"])
        if kind == "deny":
            if key == incoming:
                evidence[kind] = row
        elif key in aliases and (kind != "replicated" or row["peer"] in peers):
            evidence[kind] = row

    session = evidence.get("replicated") or evidence.get("session")
    if session and ("session_missing" in evidence or "deny" in evidence):
        return result("unknown", "Relevés de session contradictoires pour ce flux.")
    if "deny" in evidence:
        return result(
            "blocked",
            "Refus observé sur ce membre pour le flux retour.",
            evidence["deny"],
        )
    if session:
        return result(
            "observed",
            "Session observée sur ce membre, sans preuve de livraison.",
            session,
        )
    if "session_missing" in evidence:
        return result(
            "risk",
            "Session signalée absente sur ce membre.",
            evidence["session_missing"],
        )
    if len(sync) > 1:
        return result("unknown", "États de synchronisation contradictoires.")
    fault = sync.get("sync_down") or sync.get("sync_disabled")
    if fault:
        return result(
            "risk",
            "Synchronisation indisponible avec le pair de l’aller. Session non vérifiée.",
            fault,
        )
    return result("unknown", "Aucune preuve locale récente pour ce flux.")


def diagnose(normalized, forward, analysis, *, now=None):
    """Corréler les observations récentes sans conclure à une autorisation."""
    return correlate(prepare(normalized, now=now), forward, analysis)


def prepare(normalized, *, now=None):
    """Indexer une fois le relevé pour toutes les branches d'une requête."""
    instant = datetime.now(UTC) if now is None else _instant(now)
    groups = {
        d: set(c["members"]) for c in normalized["clusters"] for d in c["members"]
    }
    events = defaultdict(list)
    for row in normalized["observations"]:
        bucket = events[row["device"]]
        if timedelta(0) <= instant - _instant(row["observed_at"]) <= MAX_AGE:
            bucket.append(row)
    return groups, events, {d: c for c in normalized["clusters"] for d in c["members"]}


def correlate(index, forward, analysis):
    """Recalculer les correspondances NAT pour cet aller uniquement."""
    groups, events, clusters = index
    by_output = defaultdict(list)
    for hop in forward["hops"]:
        by_output[_tuple(hop["output"])].append(hop)
    path = analysis.get("path") or {}
    checks = []
    if forward["status"] == "delivered":
        for hop in path.get("hops", []):
            profile = hop["profile"]
            device = hop["device"]
            if (
                profile.get("kind") == "firewall"
                or profile.get("filter") == "rules"
                or device in groups
                or device in events
            ):
                checks.append(_check(hop, by_output, groups, events, clusters))
    states = {item["status"] for item in checks}
    if "blocked" in states:
        status, message = (
            "blocked",
            "Refus du flux retour observé sur un équipement traversé.",
        )
    elif "risk" in states:
        status, message = "risk", "Risque de perte de session, sans refus établi."
    elif states == {"observed"} and path.get("status") == "delivered":
        status, message = (
            "observed",
            "Session observée sur chaque membre vérifié. Livraison non confirmée.",
        )
    else:
        status, message = (
            "unknown",
            "Données insuffisantes pour confirmer la présence des sessions de retour.",
        )
    return {"status": status, "message": message, "checks": checks}
