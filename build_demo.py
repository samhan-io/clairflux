# SPDX-License-Identifier: GPL-3.0-only
"""Publie exclusivement des réponses calculées sur la maquette en mémoire."""

import shutil
import sqlite3
from contextlib import closing

from app import ROOT, api, encode, init
from tools.catalog import build


def snapshot():
    with closing(sqlite3.connect(":memory:")) as db:
        init(db, True)
        rows = api(db, "state", {})["rules"]
        rows[0]["action"] = "deny"
        change = api(
            db,
            "propose",
            {
                "kind": "json",
                "text": encode(rows),
                "editing": True,
                "base": 1,
                "note": "Essai de restriction HTTPS",
                "ticket": "DEMO-042",
            },
        )
        viewer = {"user": "Visiteur", "role": "viewer"}
        state = api(db, "state", {}, **viewer)
        reviews = {
            row["id"]: api(db, "review", row, **viewer) for row in state["history"]
        }
        samples = {}
        for device in dict.fromkeys(r["device"] for r in rows):
            for port in ("443", "22", "53"):
                flow = {
                    "base": 1,
                    "device": device,
                    "src": "10.10.1.5",
                    "dst": "10.20.0.10",
                    "proto": "tcp",
                    "port": port,
                }
                samples[f"{device}/{port}"] = {
                    "simulate": api(db, "simulate", flow, **viewer),
                    "after": api(
                        db, "simulate", dict(flow, candidate=change["id"]), **viewer
                    ),
                    "trace": api(db, "trace", flow, **viewer),
                }
        scenarios = [
            ("Paris → Nantes · 2 pare-feu", "10.10.1.5", "10.20.0.10", ""),
            ("IPv6 · route BGP", "2001:db8:10::5", "2001:db8:20::10", ""),
            ("CGNAT · liaison connue", "100.64.1.5", "192.0.2.10", "41234"),
            ("CGNAT · port inconnu", "100.64.1.5", "192.0.2.10", ""),
        ]
        scenarios.extend(
            [
                ("Switch L3 → routeur → BIG-IP", "10.90.0.5", "192.0.2.200", ""),
                ("Transit inconnu", "10.90.0.5", "192.0.2.201", ""),
                ("Refus HTTPS explicite · Lyon", "10.50.7.7", "10.20.99.2", ""),
                ("FortiGate · Central NAT", "10.10.8.5", "198.51.100.40", ""),
                ("Inter-VDOM · LAN → DMZ", "198.18.1.5", "198.18.2.10", ""),
                ("Inter-VSYS · Web autorisé", "198.18.11.5", "198.18.12.10", ""),
                ("Inter-VSYS · Admin refusé", "198.18.11.5", "198.18.12.20", ""),
                ("BIG-IP · RD 10 → parent 0", "198.18.21.5", "198.18.23.10", ""),
                ("BIG-IP · RD 10 → 20 isolé", "198.18.21.5", "198.18.23.20", ""),
                ("ECMP IPv6 · Est et Ouest", "2001:db8:31::5", "2001:db8:32::10", ""),
                ("Retour · Asymétrique", "198.18.51.5", "198.18.52.10", "51000"),
                ("Retour · Symétrique", "198.18.51.150", "198.18.52.10", "51000"),
                ("ECMP · Allers et retours", "198.18.53.5", "198.18.54.10", "51000"),
                ("HA · Réplication fictive", "198.18.55.5", "198.18.56.10", "51000"),
                ("HA · Refus fictif", "198.18.55.6", "198.18.56.10", "51000"),
                (
                    "TLS · Certificat serveur expiré",
                    "10.90.0.5",
                    "192.0.2.200",
                    "51234",
                ),
                ("TLS · Certificat VIP expiré", "10.90.0.5", "192.0.2.200", "51234"),
            ]
        )
        alternatives = {}
        for label, src, dst, sport in scenarios:
            query = {
                "base": 1,
                "device": "",
                "src": src,
                "dst": dst,
                "src_port": sport,
                "roundtrip": True,
                "proto": "tcp",
                "port": "443",
            }
            if label.startswith("TLS ·"):
                query["tls_sni"] = "vip.test" if "VIP" in label else "backend.test"
            samples[label] = api(db, "trace", query, **viewer)
            alternatives[label] = api(
                db, "trace", {**query, "multipath": True}, **viewer
            )
        return {
            "alternatives": alternatives,
            "scenarios": scenarios,
            "session": viewer,
            "state": state,
            "reviews": reviews,
            "samples": samples,
        }


def tour(data):
    """Construire les aperçus d'accueil à partir de la démo publique."""
    examples = []
    for label, anchor in (
        ("Paris → Nantes · 2 pare-feu", ""),
        ("Inter-VSYS · Admin refusé", "/vsys-refus"),
        ("TLS · Certificat serveur expiré", "/tls"),
        ("HA · Refus fictif", "/ha-refus"),
    ):
        trace = data["samples"][label]
        hops = trace["hops"]
        start = hops[0]["input"]
        steps = [["Départ · TCP 443", f"{start['src']} → {start['dst']}"]]
        if anchor == "/ha-refus":
            # Un aller et un retour parmi les branches ECMP, avec refus relevé.
            branches = data["alternatives"][label]["paths"]
            pairs = [
                (branch, reply)
                for branch in branches
                for reply in branch["return_paths"]["paths"]
                if reply["stateful"]["status"] == "blocked"
            ]
            if not pairs:
                raise ValueError("Le scénario HA n'a plus de refus observé.")
            branch, reply = pairs[0]
            check = next(
                c for c in reply["stateful"]["checks"] if c["status"] == "blocked"
            )
            steps.append(
                ["Un aller possible", " → ".join(h["device"] for h in branch["hops"])]
            )
            steps.append(["Retour simulé", " → ".join(reply["observed"])])
            verdict = "Refus observé sur " + check["device"]
        elif anchor == "/tls":
            steps.append(["Routage", " → ".join(h["device"] for h in hops[:-1])])
            steps.append(
                [
                    hops[-1]["device"] + " · Membre",
                    f"{trace['flow']['dst']}:{trace['flow']['port']}",
                ]
            )
            if hops[-1]["tls"]["blocked_at"] != "server":
                raise ValueError("Le scénario TLS a changé.")
            verdict = "Échec TLS côté serveur"
        else:
            for hop in hops:
                details = {"allow": "Autorisé", "deny": "Refusé"}[
                    hop["policy"]["action"]
                ]
                for key, translation in (("src", "SNAT"), ("dst", "DNAT")):
                    if hop["input"][key] != hop["output"][key]:
                        details += f" · {translation} → {hop['output'][key]}"
                steps.append([hop["device"] + " · " + hop["policy"]["id"], details])
            verdict = {"delivered": "Flux livré", "denied": "Flux refusé"}[
                trace["status"]
            ]
        steps.append([label, verdict])
        examples.append({"steps": steps, "href": "demo/#carte" + anchor})
    return examples


if __name__ == "__main__":
    build()
    out = ROOT / "site/demo"
    out.mkdir(exist_ok=True)
    src = ROOT / "static"
    for filename in (
        "app.js",
        "map.js",
        "icons.js",
        "overview.js",
        "trace.js",
        "style.css",
    ):
        shutil.copyfile(src / filename, out / filename)
    page = (src / "index.html").read_text(encoding="utf-8")
    page = page.replace('href="/style.css"', 'href="style.css"').replace(
        '<script defer src="/app.js">',
        '<script defer src="preview.js"></script><script defer src="app.js">',
    )
    page = page.replace('defer src="/', 'defer src="')
    (out / "index.html").write_text(page, encoding="utf-8")
    demo = snapshot()
    (out / "tour.js").write_text(
        "window.clairfluxTour = " + encode(tour(demo)) + ";\n", encoding="utf-8"
    )
    data = encode(demo)
    (out / "preview.js").write_text(
        "window.preview = " + data + ";\n", encoding="utf-8"
    )
