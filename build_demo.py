# SPDX-License-Identifier: GPL-3.0-only
"""Publie exclusivement des réponses calculées sur la maquette en mémoire."""

import shutil
import sqlite3
from contextlib import closing

from app import ROOT, api, encode, init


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
            },
        )
        viewer = {"user": "Visiteur", "role": "viewer"}
        state = api(db, "state", {}, **viewer)
        reviews = {
            row["id"]: api(db, "review", row, **viewer) for row in state["history"]
        }
        samples = {}
        for device in state["topology"]["devices"]:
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
        return {
            "session": viewer,
            "state": state,
            "reviews": reviews,
            "samples": samples,
        }


if __name__ == "__main__":
    out = ROOT / "site/demo"
    out.mkdir(exist_ok=True)
    src = ROOT / "static"
    for filename in ("app.js", "style.css"):
        shutil.copyfile(src / filename, out / filename)
    page = (src / "index.html").read_text(encoding="utf-8")
    page = page.replace('href="/style.css"', 'href="style.css"').replace(
        '<script defer src="/app.js">',
        '<script defer src="preview.js"></script><script defer src="app.js">',
    )
    (out / "index.html").write_text(page, encoding="utf-8")
    data = encode(snapshot())
    (out / "preview.js").write_text(
        "window.preview = " + data + ";\n", encoding="utf-8"
    )
