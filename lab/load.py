# SPDX-License-Identifier: GPL-3.0-only
"""Banc HTTP autonome. Exécution depuis la racine avec python -m lab.load."""

import argparse
import json
import logging
import multiprocessing
import os
import platform
import secrets
import socket
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection, HTTPException
from importlib.metadata import version
from math import ceil, isfinite
from pathlib import Path
from threading import Barrier
from time import perf_counter

from waitress import create_server, wasyncore

import app
import engine
import identity
import routing

logger = logging.getLogger(__name__)
HOST = "127.0.0.1"
LEVELS = (1, 4, 12)
THREADS = 6
FLOW = {
    "base": 1,
    "device": "lab",
    "src": "10.0.3.231",
    "dst": "192.0.2.1",
    "proto": "tcp",
    "port": "443",
}


def seed(file, accounts):
    """Les mille sources /32 sont disjointes. Le flux atteint la dernière règle."""
    rules = engine.normalize(
        [
            {
                "device": "lab",
                "id": f"R{i}",
                "src": f"10.0.{i // 256}.{i % 256}",
                "dst": FLOW["dst"],
                "proto": "tcp",
                "port": "443",
                "enabled": True,
                "action": "allow",
                "log": True,
                "owner": "lab",
            }
            for i in range(1000)
        ]
    )
    topology = routing.normalize(
        {
            "devices": ["lab"],
            "routes": [
                {"device": "lab", "prefix": "192.0.2.0/24", "next_hop": None},
                {"device": "lab", "prefix": "10.0.0.0/22", "next_hop": None},
            ],
            "nat": [],
        },
        rules,
    )
    with closing(app.connect(file)) as db, db:
        db.execute(
            "UPDATE versions SET rules=?, topology=? WHERE id=1",
            (app.encode(rules), app.encode(topology)),
        )
        for user, password in accounts:
            role = "editor" if user == "writer" else "viewer"
            identity.provision(db, user, role, password=password)


def peak_rss_bytes():
    """Lire le pic résident du processus courant, avec les unités du système."""
    system = platform.system()
    if system == "Windows":
        import ctypes
        from ctypes import wintypes

        class MemoryCounters(ctypes.Structure):
            # PROCESS_MEMORY_COUNTERS de psapi.h. Les compteurs SIZE_T
            # suivent la taille des pointeurs du processus.
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        current_process = ctypes.WinDLL("kernel32").GetCurrentProcess
        current_process.argtypes = ()
        current_process.restype = wintypes.HANDLE
        memory_info = ctypes.WinDLL("psapi").GetProcessMemoryInfo
        memory_info.argtypes = (
            wintypes.HANDLE,
            ctypes.POINTER(MemoryCounters),
            wintypes.DWORD,
        )
        memory_info.restype = wintypes.BOOL
        counters = MemoryCounters()
        counters.cb = ctypes.sizeof(counters)
        if memory_info(current_process(), ctypes.byref(counters), counters.cb):
            return counters.PeakWorkingSetSize or None
        return None

    if system in ("Linux", "Darwin"):
        import resource

        scale = 1024 if system == "Linux" else 1
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return peak * scale if peak > 0 else None
    return None


def serve(file, accounts, pipe):
    """Le serveur utilise un processus et une boucle réseau privés."""
    logging.basicConfig(level=logging.INFO)
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        port = sock.getsockname()[1]
        application = app.create_app(file, f"http://{HOST}:{port}")
        seed(file, accounts)
        channels = {}
        server = create_server(
            application, sockets=[sock], threads=THREADS, map=channels
        )
        try:
            logger.info("Waitress local prêt sur %s:%d", HOST, port)
            pipe.send(port)
            while not pipe.poll():
                wasyncore.loop(timeout=0.05, map=channels, count=1)
        finally:
            server.task_dispatcher.shutdown()
            wasyncore.close_all(channels)
            logger.info("Waitress local arrêté")
        # Le pic couvre toute la vie du serveur, y compris le démarrage.
        pipe.send(peak_rss_bytes())


def post(port, route, body, cookie=""):
    """Une connexion locale par appel, sans proxy, redirection ni reprise."""
    with closing(HTTPConnection(HOST, port, timeout=30)) as client:
        client.request(
            "POST",
            "/api/" + route,
            json.dumps(body),
            {
                "Origin": f"http://{HOST}:{port}",
                "Content-Type": "application/json",
                "Cookie": cookie,
            },
        )
        response = client.getresponse()
        raw = response.read()
        if response.status != 200:
            return f"http_{response.status}", None, ""
        return "", json.loads(raw), response.getheader("Set-Cookie", "").split(";")[0]


def login(port, user, password):
    error, data, cookie = post(port, "login", {"username": user, "password": password})
    if error or data != {"ok": True} or not cookie:
        raise RuntimeError("Échec de connexion au laboratoire.")
    return user, cookie


def sample(port, route, session):
    user, cookie = session
    try:
        body = {} if route == "state" else FLOW
        if route == "propose":
            # Proposition non approuvée. La base active reste identique pour les lecteurs.
            body = {
                "base": 1,
                "kind": "topology",
                "note": "Essai de charge",
                "text": json.dumps({"devices": ["lab"], "nat": [], "routes": []}),
            }
        error, data, _ = post(port, route, body, cookie)
        if error:
            return error
        if route == "propose":
            valid = data["id"] > 1
        elif route == "state":
            valid = (
                data["user"] == user
                and len(data["rules"]) == 1000
                and data["current"] == 1
                and bool(data["history"])
            )
        elif route == "trace":
            valid = data["status"] == "delivered"
        else:
            valid = data["id"] == "R999" and data["action"] == "allow"
        return "" if valid else "unexpected_result"
    except (OSError, HTTPException, ValueError, TypeError, KeyError) as exc:
        return type(exc).__name__


def measure(port, route, sessions, repeats):
    """Départ synchronisé, puis requêtes successives sans pause par utilisateur."""
    n = len(sessions)
    barrier = Barrier(n + 1)

    def worker(index, session):
        results = []
        operation = route
        if route == "mixed":
            operation = (
                "propose"
                if index == 0
                else ("state", "trace", "simulate")[(index - 1) % 3]
            )
        barrier.wait()
        for _ in range(repeats):
            start = perf_counter()
            error = sample(port, operation, session)
            if error and route == "mixed":
                error = f"{operation}:{error}"
            results.append((start, perf_counter(), error))
        return results

    with ThreadPoolExecutor(max_workers=n) as pool:
        futures = [pool.submit(worker, i, s) for i, s in enumerate(sessions)]
        barrier.wait()
        results = [row for f in futures for row in f.result()]
    seconds = max(r[1] for r in results) - min(r[0] for r in results)
    errors = Counter(error for _, _, error in results if error)
    latencies = sorted(
        (end - start) * 1000 for start, end, error in results if not error
    )

    def percentile(q):
        return round(latencies[ceil(q * len(latencies)) - 1], 2) if latencies else None

    return {
        "users": n,
        "operation": route,
        "requests": len(results),
        "errors": sum(errors.values()),
        "error_types": dict(errors),
        "seconds": round(seconds, 4),
        "success_rps": round(len(latencies) / seconds, 2),
        "p50_ms": percentile(0.5),
        "p95_ms": percentile(0.95),
        "max_ms": percentile(1),
    }


def run(repeats, mixed=False):
    ctx = multiprocessing.get_context("spawn")
    accounts = [(f"viewer{i}", secrets.token_urlsafe(24)) for i in range(max(LEVELS))]
    if mixed:
        accounts.append(("writer", secrets.token_urlsafe(24)))
    with tempfile.TemporaryDirectory() as tmp:
        parent, child = ctx.Pipe()
        server = ctx.Process(
            target=serve, args=(Path(tmp) / "lab.sqlite", accounts, child)
        )
        server.start()
        child.close()
        try:
            if not parent.poll(45):
                raise TimeoutError("Démarrage du laboratoire trop long.")
            port = parent.recv()
            sessions = [login(port, *pair) for pair in accounts]
            results = [
                measure(port, route, sessions[:n], repeats)
                for n in LEVELS
                for route in ("state", "trace", "simulate")
            ]
            if mixed:
                results.append(
                    measure(port, "mixed", [sessions[-1], *sessions[:-1]], repeats)
                )
        finally:
            if server.is_alive():
                parent.send("stop")
            server.join(10)
            if server.is_alive():
                server.terminate()
                server.join()
            if server.exitcode == 0 and parent.poll():
                try:
                    server_peak_rss_bytes = parent.recv()
                except EOFError:
                    server_peak_rss_bytes = None
            else:
                server_peak_rss_bytes = None
            parent.close()
        if server.exitcode != 0:
            raise RuntimeError("Arrêt anormal du laboratoire.")
    return {
        "python": platform.python_version(),
        "system": platform.system(),
        "architecture": platform.machine(),
        "logical_cpus": os.cpu_count(),
        "waitress": version("waitress"),
        "threads": THREADS,
        "rules": 1000,
        "repeats": repeats,
        "server_peak_rss_bytes": server_peak_rss_bytes,
        "results": results,
    }


def evaluate_limits(report, *, max_p95_ms, min_success_rps, max_server_rss_mib):
    """Publier les seuils demandés et les mesures qui ne les satisfont pas."""
    limits = {}
    violations = []
    for metric, threshold, upper in (
        ("p95_ms", max_p95_ms, True),
        ("success_rps", min_success_rps, False),
        ("server_peak_rss_mib", max_server_rss_mib, True),
    ):
        if threshold is None:
            continue
        limits[metric] = threshold
        if metric == "server_peak_rss_mib":
            peak = report["server_peak_rss_bytes"]
            values = [({}, peak / 1024**2 if peak is not None else None)]
        else:
            values = [
                ({"operation": row["operation"], "users": row["users"]}, row[metric])
                for row in report["results"]
            ]
        for scenario, value in values:
            if value is None or (value > threshold if upper else value < threshold):
                violations.append(
                    dict(scenario, metric=metric, measured=value, limit=threshold)
                )
    return limits, violations


def positive_threshold(value):
    number = float(value)
    if not isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("Indiquer un nombre fini strictement positif.")
    return number


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--quick",
        action="store_true",
        help="Un appel par utilisateur et par scénario au lieu de 20.",
    )
    parser.add_argument(
        "--mixed",
        action="store_true",
        help="Ajouter un rédacteur concurrent aux lecteurs.",
    )
    parser.add_argument(
        "--max-p95-ms",
        type=positive_threshold,
        help="P95 maximal en millisecondes pour chaque scénario.",
    )
    parser.add_argument(
        "--min-success-rps",
        type=positive_threshold,
        help="Débit minimal en requêtes réussies par seconde pour chaque scénario.",
    )
    parser.add_argument(
        "--max-server-rss-mib",
        type=positive_threshold,
        help="Pic maximal de mémoire résidente du serveur en Mio.",
    )
    args = parser.parse_args()
    report = run(1 if args.quick else 20, args.mixed)
    report["limits"], report["limit_violations"] = evaluate_limits(
        report,
        max_p95_ms=args.max_p95_ms,
        min_success_rps=args.min_success_rps,
        max_server_rss_mib=args.max_server_rss_mib,
    )
    print(json.dumps(report, indent=2))
    raise SystemExit(
        int(
            any(row["errors"] for row in report["results"])
            or bool(report["limit_violations"])
        )
    )
