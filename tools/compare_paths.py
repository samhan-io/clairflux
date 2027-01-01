# SPDX-License-Identifier: GPL-3.0-only
"""Comparer les chemins simulés, avec retour facultatif, sans accès réseau."""

import argparse
import json
import sqlite3
from contextlib import closing
from pathlib import Path

import contexts
import return_path
import routing


def _signature(path):
    """Ignorer les horodatages et provenances qui ne modifient pas le trajet."""
    hops = []
    for hop in path["hops"]:
        item = {
            k: hop[k]
            for k in ("device", "output", "virtual", "context_link", "steps")
            if k in hop
        }
        item["context"] = {
            k: v for k, v in hop["profile"].items() if k in contexts.PROFILE_FIELDS
        }
        for label, fields in (
            ("policy", ("id", "action")),
            ("route", ("prefix", "next_hop", "protocol", *contexts.LINK_FIELDS)),
        ):
            row = hop.get(label)
            if row:
                item[label] = {k: row[k] for k in fields if k in row}
        item["nat"] = [
            {"type": n["type"], "ids": sorted(n["ids"]), "after": n["after"]}
            for n in hop["nat"]
        ]
        hops.append(item)
    return {"status": path["status"], "hops": hops, "flow": path["flow"]}


def compare(before, after, *, roundtrip=False, **flow):
    """Comparer des ensembles, sans apparier les branches par ordre de parcours."""
    result = {"flow": flow}
    if roundtrip:
        result["roundtrip"] = True
    signatures = []
    for name, (topology, rules) in (("before", before), ("after", after)):
        compiled = routing.compile_policy(topology, rules)
        trace = routing.trace_paths_compiled(compiled, **flow)
        # Un budget par instantané, commun à tous ses allers comme sur la carte.
        budget = return_path.Budget() if roundtrip else None
        paths = set()
        verdicts = set()
        complete, truncated = trace["complete"], trace["truncated"]
        for path in trace["paths"]:
            signature = _signature(path)
            if roundtrip and path["status"] == "delivered":
                replies = return_path.analyze_paths(compiled, path, budget=budget)
                complete &= replies["complete"]
                truncated |= replies["truncated"]
                # Garder les retours attachés au flux traduit de leur aller.
                returns = set()
                for reply in replies["paths"]:
                    verdicts.add(reply["verdict"])
                    branch = {
                        "verdict": reply["verdict"],
                        "path": _signature(reply["path"]) if reply["path"] else None,
                    }
                    returns.add(json.dumps(branch, sort_keys=True))
                signature["returns"] = [json.loads(r) for r in sorted(returns)]
            paths.add(json.dumps(signature, sort_keys=True))
        signatures.append(paths)
        result[name] = {
            "complete": complete,
            "truncated": truncated,
            "distinct": len(paths),
            "statuses": sorted({p["status"] for p in trace["paths"]}),
        }
        if roundtrip:
            result[name]["return_verdicts"] = sorted(verdicts)
    old, new = signatures
    result["changed"] = (
        old != new
        if result["before"]["complete"] and result["after"]["complete"]
        else None
    )
    result["only_before"] = [json.loads(p) for p in sorted(old - new)]
    result["only_after"] = [json.loads(p) for p in sorted(new - old)]
    return result


def compare_request(path, candidate, **flow):
    """Relire les deux versions liées à la demande dans une même transaction."""
    import app

    uri = Path(path).resolve(strict=True).as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        row = db.execute(
            "SELECT id,base,status,ticket FROM versions WHERE id=? AND base>0",
            (candidate,),
        ).fetchone()
        if not row:
            raise ValueError("Demande introuvable.")
        snapshots = []
        for number in (row["base"], row["id"]):
            rules, _ = app.fetch(db, number)
            snapshots.append((app.topology_for(db, number, rules), rules))
    return {"request": dict(row), **compare(*snapshots, **flow)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("before", "after"):
        parser.add_argument(
            "--" + name,
            nargs=2,
            type=Path,
            metavar=("TOPOLOGY", "RULES"),
        )
    parser.add_argument("--db", type=Path)
    parser.add_argument("--candidate", type=int)
    parser.add_argument("--device")
    parser.add_argument("--src", required=True)
    parser.add_argument("--dst", required=True)
    parser.add_argument("--proto", choices=("tcp", "udp"), required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--src-port", type=int)
    parser.add_argument(
        "--roundtrip",
        action="store_true",
        help="Comparer aussi les retours L3 des allers livrés.",
    )
    args = vars(parser.parse_args())
    db, candidate = args.pop("db"), args.pop("candidate")
    before, after = args.pop("before"), args.pop("after")
    try:
        if db and candidate is not None and not (before or after):
            report = compare_request(db, candidate, **args)
        elif before and after and not db and candidate is None:
            snapshots = [
                [json.loads(path.read_text(encoding="utf-8-sig")) for path in pair]
                for pair in (before, after)
            ]
            report = compare(*snapshots, **args)
        else:
            parser.error("Choisir --before et --after ou --db et --candidate.")
    except sqlite3.Error:
        parser.error("Base de versions inaccessible ou incompatible.")
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
