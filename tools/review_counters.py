# SPDX-License-Identifier: GPL-3.0-only
"""Joindre des relevés horodatés à un export JSON de règles ClairFlux."""

import argparse
import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path

import engine

MAX_BYTES = 5 * 1024**2
MAX_COUNTER = 2**64 - 1
TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)


def _unique_pairs(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Clé JSON dupliquée.")
    return fields


def _load(raw):
    if len(raw) > MAX_BYTES:
        raise ValueError("Fichier supérieur à 5 Mio.")
    return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique_pairs)


def _read(path):
    with path.open("rb") as stream:
        return stream.read(MAX_BYTES + 1)


def _timestamp(value, now):
    if (
        not isinstance(value, str)
        or not TIMESTAMP.fullmatch(value)
        or value.endswith("-00:00")
    ):
        raise ValueError("Horodatage RFC 3339 avec fuseau connu requis.")
    stamp = datetime.fromisoformat(value).astimezone(UTC)
    if stamp > now:
        raise ValueError("Horodatage du relevé dans le futur.")
    return stamp.isoformat()


def review(export, counters, *, now=None):
    """Conserver les compteurs bruts et l'origine déclarée de chaque relevé."""
    now = now or datetime.now(UTC)
    rows = _load(export)
    if not isinstance(rows, list) or any(
        not isinstance(row, dict) or row.keys() - {"origin"} != set(engine.FIELDS)
        for row in rows
    ):
        raise ValueError("Export JSON de règles ClairFlux requis.")
    rules = engine.normalize(rows)
    keys = {(rule["device"], rule["id"]) for rule in rules}
    digest = hashlib.sha256(export).hexdigest()
    data = _load(counters)
    if not isinstance(data, dict) or data.keys() != {"export_sha256", "observations"}:
        raise ValueError("Champs du fichier de relevés invalides.")
    if data["export_sha256"] != digest:
        raise ValueError("Empreinte du fichier de règles différente du relevé.")
    observations = data["observations"]
    if not isinstance(observations, list) or len(observations) > len(rules):
        raise ValueError("Un relevé au plus par règle de l’export.")

    evidence = {}
    for row in observations:
        if not isinstance(row, dict) or row.keys() != {
            "device",
            "id",
            "observed_at",
            "source",
            "hits",
        }:
            raise ValueError("Champs d’une observation invalides.")
        if not isinstance(row["device"], str) or not isinstance(row["id"], str):
            raise ValueError("Identifiants du relevé invalides.")
        key = row["device"], row["id"]
        if key not in keys or key in evidence:
            raise ValueError("Règle absente de l’export ou relevé dupliqué.")
        source = row["source"]
        if (
            not isinstance(source, str)
            or not 1 <= len(source) <= 160
            or (not source.isprintable() or source != source.strip())
        ):
            raise ValueError("Source du relevé invalide.")
        hits = row["hits"]
        if hits is not None and (type(hits) is not int or not 0 <= hits <= MAX_COUNTER):
            raise ValueError("Compteur entier non signé sur 64 bits ou null requis.")
        evidence[key] = {
            "observed_at": _timestamp(row["observed_at"], now),
            "source": source,
            # Chaîne décimale pour conserver la précision chez les lecteurs JSON.
            "hits": None if hits is None else str(hits),
            "status": "unavailable" if hits is None else "positive" if hits else "zero",
        }

    return {
        "export_sha256": digest,
        "reviewed_at": now.isoformat(),
        "rules": [
            {
                "device": rule["device"],
                "id": rule["id"],
                **engine.origin_fields(rule),
                **evidence.get(
                    (rule["device"], rule["id"]),
                    {"status": "missing", "hits": None},
                ),
            }
            for rule in rules
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rules", type=Path, required=True)
    parser.add_argument("--counters", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = review(_read(args.rules), _read(args.counters))
    except (ValueError, OverflowError, RecursionError, OSError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
