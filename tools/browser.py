# SPDX-License-Identifier: GPL-3.0-only
"""Parcours Chromium. Lancer depuis la racine après avoir généré la démo."""

import secrets
import sys
from contextlib import closing, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread

from flask import Flask
from playwright.sync_api import sync_playwright
from waitress import create_server

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import app
import identity


@contextmanager
def serve(application, port):
    server = create_server(application, host="127.0.0.1", port=port)
    thread = Thread(target=server.run, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.close()
        thread.join(timeout=3)


def navigate(page, name):
    page.get_by_role("button", name=name, exact=True).first.click()


def explore(page):
    navigate(page, "Cartographie")
    page.locator(".device-node").first.click()
    assert "sélectionné" in page.locator("#map-selection").inner_text()
    navigate(page, "Tracer le chemin")
    page.locator("#trace-result").get_by_text("Statut : delivered").wait_for()
    for index, status in enumerate(
        ["delivered", "delivered", "unknown_binding", "delivered", "unknown_filter"], 1
    ):
        page.locator("select[name=scenario]").select_option(index=index)
        navigate(page, "Tracer le chemin")
        page.locator("#trace-result").get_by_text("Statut : " + status).wait_for()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    navigate(page, "Conformité")
    with page.expect_download() as download:
        page.locator("#report-download").click()
    assert download.value.suggested_filename.endswith(".json")
    navigate(page, "Simulateur")
    navigate(page, "Simuler")
    page.get_by_text("Autorisé", exact=True).wait_for()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")


def check():
    with TemporaryDirectory() as tmp, sync_playwright() as pw:
        browser = pw.chromium.launch()
        errors = []
        page = browser.new_page(viewport={"width": 1440, "height": 920})
        page.set_default_timeout(6000)
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on(
            "console",
            lambda msg: errors.append(msg.text) if msg.type == "error" else None,
        )
        site = Flask(
            "preview", static_folder=str(app.ROOT / "site"), static_url_path=""
        )
        with serve(site, 19861) as url:
            page.goto(url + "/index.html")
            page.goto(url + "/manuel/index.html")
            page.goto(url + "/compatibilite/index.html")
            page.locator("select").select_option("API")
            assert page.locator("article:visible").count() >= 6
            page.locator("input").fill("Azure")
            assert page.locator("article:visible").count() == 1
            page.set_viewport_size({"width": 390, "height": 844})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.set_viewport_size({"width": 1440, "height": 920})
            page.goto(url + "/demo/index.html")
            explore(page)
            assert not page.locator("#import").is_visible()
            page.locator("[name=candidate]").select_option(index=1)
            navigate(page, "Simuler")
            page.get_by_text("Refusé", exact=True).wait_for()
            print("PASS site, manuel, carte, démo et comparaison")
        demo = app.create_app(Path(tmp) / "demo.sqlite", "http://127.0.0.1:19862", True)
        with serve(demo, 19862) as url:
            page.set_viewport_size({"width": 390, "height": 844})
            page.goto(url)
            explore(page)
            navigate(page, "Cartographie")
            navigate(page, "Proposer une topologie")
            page.get_by_text("Ajouter un équipement du catalogue").click()
            page.locator("#catalog").select_option("fortinet-fortigate")
            page.locator("#asset").fill("FG-01")
            navigate(page, "Ajouter au JSON")
            assert "fortinet-fortigate" in page.locator("dialog textarea").input_value()
            navigate(page, "Fermer")
            print("PASS mobile, catalogue et suivi de chemin")
        server = app.create_app(Path(tmp) / "server.sqlite", "http://127.0.0.1:19863")
        password = secrets.token_urlsafe(24)
        with closing(app.connect(Path(tmp) / "server.sqlite")) as db, db:
            for role in ("editor", "reviewer", "viewer"):
                identity.provision(db, role, role, password=password)
        with serve(server, 19863) as url:
            page.set_viewport_size({"width": 1440, "height": 920})
            page.goto(url)
            for role in ("editor", "reviewer", "viewer"):
                page.locator("[name=username]").fill(role)
                page.locator("[name=password]").fill(password)
                navigate(page, "Connexion")
                page.locator("#logout").wait_for()
                if role == "editor":
                    navigate(page, "Importer")
                    page.locator("[name=kind]").select_option("fortigate")
                    page.locator("dialog [name=device]").fill("LAB")
                    page.locator("input[type=file]").set_input_files(
                        "fixtures/vendors/fortigate.conf"
                    )
                    page.locator("[name=note]").fill("Essai")
                    navigate(page, "Préparer la comparaison")
                    page.locator("dialog #save").wait_for()
                    assert not page.locator("[data-status=accepted]").count()
                    navigate(page, "Fermer")
                elif role == "reviewer":
                    navigate(page, "Changements")
                    navigate(page, "Examiner →")
                    page.locator("[data-status=accepted]").click()
                    page.get_by_role("heading", name="Journal", exact=True).wait_for()
                else:
                    navigate(page, "Règles")
                    assert page.locator("tbody tr").count() > 0
                    assert not page.locator("#import").is_visible()
                    assert not page.locator("#add").count()
                navigate(page, "Déconnexion")
                page.locator("[name=username]").wait_for()
            print("PASS import, décision séparée et consultation")
        browser.close()
        assert not errors, errors


if __name__ == "__main__":
    check()
