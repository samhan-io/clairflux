# SPDX-License-Identifier: GPL-3.0-only
"""Relevés /var/log/ltm et observation des échecs de négociation avec tuple."""

import hashlib
import json
import re
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address

from vendors import check, unique

_MONTHS = [
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
]
_RFC3339 = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})"
_LOCAL = r"[A-Z][a-z]{2} {1,2}[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2}"
_PROCESS = r"tmm[0-9]*\[[0-9]+\]"
_BODY = (
    r"(?P<code>01260013):[0-7]: SSL Handshake failed for TCP "
    r"(?P<src>[0-9A-Fa-f:.%\[\]]+) -> (?P<dst>[0-9A-Fa-f:.%\[\]]+)"
)
_LINE = re.compile(
    rf"(?P<stamp>{_RFC3339}|{_LOCAL}) +(?P<host>[a-zA-Z0-9_.-]+) +"
    rf"(?:debug|info|notice|warning|err|error|crit|alert|emerg) +"
    rf"(?P<process>{_PROCESS}): {_BODY}"
)


def _endpoint(literal):
    if literal.startswith("["):
        address, port = literal[1:].split("]:", 1)
    elif literal.count(":") > 1 and "." in literal.rsplit(":", 1)[-1]:
        # La forme TMOS avec port séparé par un point en IPv6.
        address, port = literal.rsplit(".", 1)
    else:
        address, port = literal.rsplit(":", 1)
    if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        raise ValueError
    address, separator, domain = address.partition("%")
    if separator:
        if not re.fullmatch(r"[0-9]{1,5}", domain) or int(domain) > 65534:
            raise ValueError
        route_domain = int(domain)
    else:
        route_domain = None
    if literal.startswith("[") and ":" not in address:
        raise ValueError
    return ip_address(address), int(port), route_domain


def _timestamp(value, now, tz):
    if value[0].isdigit():
        return datetime.fromisoformat(value).astimezone(UTC)
    if tz is None or now.tzinfo is None or now.utcoffset() is None:
        raise ValueError
    month, day, time = value.split()
    month = _MONTHS.index(month) + 1
    hour, minute, second = map(int, time.split(":"))
    year = now.astimezone(tz).year
    for candidate in (year, year - 1):
        try:
            naive = datetime(candidate, month, int(day), hour, minute, second)
        except ValueError:
            continue
        local = naive.replace(tzinfo=tz)
        stamp = local.astimezone(UTC)
        if stamp > now + timedelta(minutes=5):
            continue
        if (
            local.utcoffset() is None
            or local.utcoffset() != local.replace(fold=1).utcoffset()
            or stamp.astimezone(tz).replace(tzinfo=None) != naive
        ):
            raise ValueError
        return stamp
    raise ValueError


def parse(line, *, now, tz):
    """Un échec de handshake observe une interruption, sans conclure à sa cause."""
    if not isinstance(line, str) or len(line) > 2048:
        return None
    row = _LINE.fullmatch(line)
    if row is None:
        return None
    try:
        observed_at = _timestamp(row["stamp"], now, tz).isoformat()
        src, src_port, src_rd = _endpoint(row["src"])
        dst, port, dst_rd = _endpoint(row["dst"])
    except ValueError, OverflowError:
        return None
    if src.version != dst.version or src.is_unspecified or dst.is_unspecified:
        return None
    result = {
        "src": str(src),
        "src_port": src_port,
        "dst": str(dst),
        "port": port,
        "src_rd": src_rd,
        "dst_rd": dst_rd,
        "observed_at": observed_at,
        "code": row["code"],
        "reason": "Négociation TLS interrompue",
    }
    key = [row["host"], row["process"], result]
    return {
        **result,
        "reference": hashlib.sha256(
            json.dumps(key, sort_keys=True).encode()
        ).hexdigest(),
    }


_PATH = "/mgmt/tm/sys/log/ltm/stats?options=lines,200"


def fetch(client):
    """Lire le relevé borné. Ne jamais suivre les liens ni afficher le texte reçu."""
    raw = client.request("GET", _PATH, headers={"X-F5-Auth-Token": client.secret})
    try:
        document = json.loads(raw, object_pairs_hook=unique)
    except ValueError, UnicodeError:
        raise ValueError("Réponse iControl REST des journaux invalide.") from None
    check(
        isinstance(document, dict)
        and document.get("kind") == "tm:sys:log:logstats"
        and not document.get("nextLink")
        and "code" not in document,
        "Relevé iControl REST des journaux hors format.",
    )
    section = document.get("apiRawValues")
    check(isinstance(section, dict), "Relevé des journaux BIG-IP absent.")
    content = section.get("apiAnonymous")
    check(isinstance(content, str), "Relevé des journaux BIG-IP absent.")
    check(
        "Maximum line count" not in content,
        "Le relevé des journaux BIG-IP dépasse la limite du serveur.",
    )
    lines = [
        line
        for line in content.splitlines()
        if _LINE.fullmatch(line) or ">: CF_TLS1 " in line
    ]
    check(len(lines) <= 200, "Relevé des journaux BIG-IP trop volumineux.")
    return lines
