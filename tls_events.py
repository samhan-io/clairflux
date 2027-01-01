# SPDX-License-Identifier: GPL-3.0-only
"""Corréler les deux connexions TCP d'un BIG-IP sans conserver le journal brut."""

import hashlib
import json
import re
from collections import defaultdict
from datetime import UTC, datetime

import equipment
from connectors import ltm_events

WINDOW = 300
SKEW = 10
VERIFY = {
    9: "certificat pas encore valide",
    10: "certificat expiré dans la chaîne",
    18: "certificat autosigné",
    19: "certificat autosigné dans la chaîne",
    20: "émetteur introuvable localement",
    23: "certificat révoqué",
    62: "nom d’hôte incompatible",
}
RULE = re.compile(
    rf"(?:{ltm_events._RFC3339}|{ltm_events._LOCAL}) +[a-zA-Z0-9_.-]+ +(?:info|notice|warning|err) tmm\d*\[\d+\]: "
    r"Rule /Common/clairflux-tls <(CLIENTSSL_CLIENTCERT|SERVER_CONNECTED|SERVERSSL_SERVERCERT)>: "
    r"CF_TLS1 ([0-9]{10}) (bind|verify_client|verify_server) ([0-9a-fA-F:.% -]+) ([0-9]{1,3})"
)


def _pair(fields):
    endpoints = []
    for ip, port in (fields[:2], fields[2:]):
        address, number, domain = ltm_events._endpoint(f"{ip}:{port}")
        if address.is_unspecified:
            raise ValueError
        endpoints.append((str(address), number, domain or 0))
    if (":" in endpoints[0][0]) != (":" in endpoints[1][0]):
        raise ValueError
    return endpoints


def _signal(line):
    match = RULE.fullmatch(line)
    if not match:
        return None
    event, stamp, kind, body, code = match.groups()
    if (
        event
        != {
            "bind": "SERVER_CONNECTED",
            "verify_client": "CLIENTSSL_CLIENTCERT",
            "verify_server": "SERVERSSL_SERVERCERT",
        }[kind]
    ):
        return None
    fields = body.split()
    if len(fields) != 8 or (kind == "bind") != (int(code) == 0):
        return None
    front = _pair(fields[:4])
    if kind == "verify_client":
        if fields[4:] != ["-", "0", "-", "0"]:
            return None
        back = []
    else:
        back = _pair(fields[4:])
    return {
        "front": front,
        "back": back,
        "verify": int(code),
        "observed_at": datetime.fromtimestamp(int(stamp), UTC).isoformat(),
    }


def store(db, base, device, revision, lines, tz):
    """Réduire chaque ligne à des données typées dans la transaction du collecteur."""
    now = datetime.now(UTC)
    end = int(now.timestamp())
    lower = max(
        end - WINDOW,
        int(
            datetime.fromisoformat(
                equipment.history(db, device)[0]["changed_at"]
            ).timestamp()
        ),
        db.execute(
            "SELECT unixepoch(decided) FROM versions WHERE id=?", (base,)
        ).fetchone()[0]
        or 0,
    )
    db.execute("""CREATE TABLE IF NOT EXISTS tls_events (
        version INTEGER, device TEXT, revision INTEGER, ref TEXT PRIMARY KEY,
        stamp INTEGER, payload TEXT)""")
    db.execute("CREATE INDEX IF NOT EXISTS tls_time ON tls_events(stamp)")
    db.execute(
        "DELETE FROM tls_events WHERE stamp < ? OR version <> ?", (end - WINDOW, base)
    )
    db.execute("""CREATE TABLE IF NOT EXISTS tls_poll (
        device TEXT PRIMARY KEY, version INTEGER, revision INTEGER, stamp INTEGER, lines INTEGER)""")
    db.execute(
        "INSERT OR REPLACE INTO tls_poll VALUES(?,?,?,?,?)",
        (device, base, revision, end, len(lines)),
    )
    count = 0
    for line in lines:
        if len(line) > 2048:
            continue
        try:
            row = ltm_events.parse(line, now=now, tz=tz) or _signal(line)
        except ValueError, OverflowError, OSError:
            continue
        if not row:
            continue
        stamp = int(datetime.fromisoformat(row["observed_at"]).timestamp())
        if not lower <= stamp <= end:
            continue
        payload = json.dumps(row, sort_keys=True)
        ref = hashlib.sha256(
            json.dumps([base, device, revision, payload]).encode()
        ).hexdigest()
        count += db.execute(
            "INSERT OR IGNORE INTO tls_events VALUES(?,?,?,?,?,?)",
            (base, device, revision, ref, stamp, payload),
        ).rowcount
    db.execute("""DELETE FROM tls_events WHERE rowid IN
        (SELECT rowid FROM tls_events ORDER BY stamp DESC,rowid DESC LIMIT -1 OFFSET 20000)""")
    return count


def status(db, base):
    """Dernière lecture réussie, indépendante de la présence d'échecs."""
    if not db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='tls_poll'"
    ).fetchone():
        return []
    active = {
        (r["id"], r["revision"]) for r in equipment.list_all(db) if not r["archived"]
    }
    return [
        {
            "device": device,
            "at": datetime.fromtimestamp(stamp, UTC).isoformat(),
            "lines": lines,
        }
        for device, rev, stamp, lines in db.execute(
            "SELECT device,revision,stamp,lines FROM tls_poll WHERE version=? ORDER BY device",
            (base,),
        )
        if (device, rev) in active
    ]


def _wire(pair):
    return tuple(sorted(map(tuple, pair)))


def recent(db, base, topology):
    """Index par équipement, RD, IP et ports. Le temps seul ne permet aucune attribution."""
    if not db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='tls_events'"
    ).fetchone():
        return []
    active = {
        (r["id"], r["revision"])
        for r in equipment.list_all(db)
        if not r["archived"] and r["technology"] == "f5-bigip-ltm"
    }
    vips = {}
    for v in topology["virtuals"]:
        if v["proto"] == "tcp":
            device = v["device"]
            rd = topology["profiles"][device].get("route_domain", 0)
            vips[device, (v["vip"], v["port"], rd)] = {
                (m["ip"], m["port"], m.get("route_domain", rd)) for m in v["members"]
            }
    # Une réutilisation intensive du même port ne doit pas imposer un
    # parcours de tout l'historique pour chaque échec. Deux associations
    # distinctes suffisent à prouver l'ambiguïté, deux codes le conflit.
    signals = defaultdict(dict)
    failures = []
    end = int(datetime.now(UTC).timestamp())
    for dev, rev, ref, stamp, raw in db.execute(
        """SELECT device,revision,ref,stamp,payload FROM tls_events
            WHERE version=? AND stamp BETWEEN ? AND ? ORDER BY stamp DESC,rowid DESC""",
        (base, end - WINDOW, end),
    ):
        if (dev, rev) not in active:
            continue
        row = json.loads(raw)
        if "front" in row:
            front = tuple(map(tuple, row["front"]))
            back = tuple(map(tuple, row["back"]))
            bucket = signals[dev, _wire(back or front), stamp]
            key = front, back
            if key in bucket or len(bucket) < 2:
                codes = bucket.setdefault(key, set())
                if row["verify"] and len(codes) < 2:
                    codes.add(row["verify"])
        else:
            failures.append((dev, ref, stamp, row))
    result = []
    for dev, ref, stamp, row in failures:
        pair = (
            (row["src"], row["src_port"], row["src_rd"] or 0),
            (row["dst"], row["port"], row["dst_rd"] or 0),
        )
        choices = {
            (front, ())
            for front in (pair, pair[::-1])
            if (dev, front[1]) in vips and front[0][2] == front[1][2]
        }
        evidence = defaultdict(set)
        wire = _wire(pair)
        for t in range(stamp - SKEW, stamp + SKEW + 1):
            for key, codes in signals.get((dev, wire, t), {}).items():
                if key[1]:
                    choices.add(key)
                evidence[key].update(codes)
            if len(choices) > 1:
                break
        item = dict(
            row,
            device=dev,
            reference=ref,
            side="",
            member="",
            member_port=0,
            ambiguous=len(choices) > 1,
            reason="Échec TLS sans association unique à une VIP",
        )
        if len(choices) == 1:
            front, back = choices.pop()
            src, vip = front
            members = vips.get((dev, vip))
            if (
                members is not None
                and src[2] == vip[2]
                and (not back or back[1] in members)
            ):
                codes = evidence[front, back]
                reason = "Échec de négociation TLS, cause non consignée"
                if len(codes) == 1:
                    n = next(iter(codes))
                    reason = (
                        f"Échec TLS · indice X.509 {n} ({'serveur' if back else 'client mTLS'}) · "
                        + VERIFY.get(n, "erreur de vérification")
                    )
                elif codes:
                    reason = "Échec TLS · indices X.509 contradictoires"
                item.update(
                    src=src[0],
                    src_port=src[1],
                    dst=vip[0],
                    port=vip[1],
                    src_rd=src[2],
                    dst_rd=vip[2],
                    side="server" if back else "client",
                    reason=reason,
                )
                if back:
                    item.update(
                        member=back[1][0], member_port=back[1][1], member_rd=back[1][2]
                    )
        result.append(item)
    return result
