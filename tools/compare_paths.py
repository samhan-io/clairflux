# SPDX-License-Identifier: GPL-3.0-only
"""Comparer les branches aller simulées pour un même flux, sans accès réseau."""

import argparse
import json
from pathlib import Path

import contexts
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
    return json.dumps(
        {"status": path["status"], "hops": hops, "flow": path["flow"]},
        sort_keys=True,
    )


def compare(before, after, **flow):
    """Comparer des ensembles, sans apparier les branches par ordre de parcours."""
    result = {"flow": flow}
    signatures = []
    for name, (topology, rules) in (("before", before), ("after", after)):
        trace = routing.trace_paths(topology, rules, **flow)
        paths = {_signature(p) for p in trace["paths"]}
        signatures.append(paths)
        result[name] = {
            "complete": trace["complete"],
            "truncated": trace["truncated"],
            "distinct": len(paths),
            "statuses": sorted({p["status"] for p in trace["paths"]}),
        }
    old, new = signatures
    result["changed"] = (
        old != new
        if result["before"]["complete"] and result["after"]["complete"]
        else None
    )
    result["only_before"] = [json.loads(p) for p in sorted(old - new)]
    result["only_after"] = [json.loads(p) for p in sorted(new - old)]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("before", "after"):
        parser.add_argument(
            "--" + name,
            required=True,
            nargs=2,
            type=Path,
            metavar=("TOPOLOGY", "RULES"),
        )
    parser.add_argument("--device")
    parser.add_argument("--src", required=True)
    parser.add_argument("--dst", required=True)
    parser.add_argument("--proto", choices=("tcp", "udp"), required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--src-port", type=int)
    args = vars(parser.parse_args())
    try:
        snapshots = [
            [
                json.loads(path.read_text(encoding="utf-8-sig"))
                for path in args.pop(name)
            ]
            for name in ("before", "after")
        ]
        report = compare(*snapshots, **args)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
