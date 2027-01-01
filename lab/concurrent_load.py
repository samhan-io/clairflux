# SPDX-License-Identifier: GPL-3.0-only
"""Charge locale simultanée sur la même base de recette, sans transport HTTP."""

import json
import os
import platform
import sqlite3
import tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from math import ceil
from pathlib import Path
from threading import Barrier
from time import perf_counter

import app
import test_tls_watch as fixture
import tls_watch
from lab.load import peak_rss_bytes

FLOW = {
    "base": 1,
    "src": "198.18.53.5",
    "dst": "198.18.54.10",
    "src_port": 51000,
    "port": 443,
    "proto": "tcp",
    "multipath": True,
    "roundtrip": True,
}


def operation(args, kind, i):
    """Chaque opération prend sa propre connexion, comme une requête du serveur."""
    if kind == "collect":
        line = fixture.failure(fixture.FRONT.replace("51234", str(40000 + i)))
        args.syslog.write_text(fixture.log(line), encoding="utf-8")
        return tls_watch.poll(args) == 1
    with closing(app.connect(args.db)) as db, db:
        db.execute("BEGIN IMMEDIATE" if kind == "propose" else "BEGIN")
        if kind == "propose":
            data = {"base": 1, "kind": "topology", "note": f"Essai {i}", "text": "{}"}
            return app.api(db, kind, data, "writer", "editor")["id"] == i + 2
        if kind == "state":
            state = app.api(db, kind, {}, "reader", "viewer")
            return state["current"] == 1 and bool(state["history"])
        result = app.api(db, "trace", FLOW, "reader", "viewer")
        return (
            result["complete"]
            and len(result["paths"]) == 2
            and all(
                p["status"] == "delivered" and len(p["return_paths"]["paths"]) == 2
                for p in result["paths"]
            )
        )


def run(repeats=20):
    if "CLAIRFLUX_EQUIPMENT_DSN" in os.environ:
        raise RuntimeError("Désactiver le registre externe pour ce banc local.")
    kinds = ("collect", "propose", "state", "trace")
    barrier = Barrier(len(kinds), timeout=30)

    def worker(kind):
        samples = []
        for i in range(repeats):
            # Repartir ensemble à chaque tour, même après une opération lente.
            barrier.wait()
            start = perf_counter()
            try:
                error = "" if operation(args, kind, i) else "unexpected_result"
            except (OSError, sqlite3.Error, ValueError) as exc:
                error = type(exc).__name__
            samples.append((start, perf_counter(), error))
        return samples

    with tempfile.TemporaryDirectory() as tmp:
        args = fixture.setup_lab(Path(tmp) / "load.sqlite")
        with ThreadPoolExecutor(max_workers=len(kinds)) as pool:
            groups = dict(zip(kinds, pool.map(worker, kinds)))
        with closing(app.connect(args.db)) as db:
            counts = [
                db.execute(q).fetchone()[0]
                for q in (
                    "SELECT COUNT(*) FROM versions WHERE status='pending'",
                    "SELECT COUNT(*) FROM tls_events",
                )
            ]
    rows = [sample for group in groups.values() for sample in group]
    seconds = max(r[1] for r in rows) - min(r[0] for r in rows)

    def summary(samples):
        times = sorted((end - start) * 1000 for start, end, err in samples if not err)
        return {
            "errors": len(samples) - len(times),
            "causes": sorted({r[2] for r in samples if r[2]}),
            "p95_ms": round(times[ceil(len(times) * 0.95) - 1], 2) if times else None,
        }

    stats = summary(rows)
    return dict(
        system=platform.system(),
        python=platform.python_version(),
        logical_cpus=os.cpu_count(),
        peak_rss_bytes=peak_rss_bytes(),
        operations=len(rows),
        **stats,
        success_rps=round((len(rows) - stats["errors"]) / seconds, 2),
        consistent=counts == [repeats, repeats],
        pending=counts[0],
        events=counts[1],
        details={kind: summary(samples) for kind, samples in groups.items()},
    )


if __name__ == "__main__":
    report = run()
    print(json.dumps(report, indent=2))
    raise SystemExit(int(report["errors"] != 0 or not report["consistent"]))
