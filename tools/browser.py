# SPDX-License-Identifier: GPL-3.0-only
"""Parcours Chromium. Lancer depuis la racine après avoir généré la démo."""

import json
import secrets
import socket
import sys
from contextlib import closing, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch

from flask import Flask
from playwright.sync_api import sync_playwright
from waitress import create_server

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import app
import identity
import test_tls_watch as lab
import tls_runner
import tls_settings


@contextmanager
def serve(factory):
    """Garder le port attribué par le système entre la création de l'origine et l'écoute."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        origin = f"http://127.0.0.1:{sock.getsockname()[1]}"
        server = create_server(factory(origin), sockets=[sock])
        with running(server):
            yield origin


@contextmanager
def running(server):
    thread = Thread(target=server.run, daemon=True)
    thread.start()
    try:
        yield
    finally:
        server.close()
        thread.join(timeout=3)


def navigate(page, name):
    page.get_by_role("button", name=name, exact=True).first.click()


def explore(page):
    navigate(page, "Cartographie")
    page.locator("#map-canvas[data-status=delivered]").wait_for()
    scene = page.locator("#map-view")
    assert (
        "PAR-SNAT-001" in scene.text_content()
        and "NTE-DNAT-001" in scene.text_content()
    )
    navigate(page, "Topologie")
    assert scene.locator(".traversed").count() == 2
    page.locator("[data-map-type=policy]").check()
    page.locator("[data-map-type=nat]").check()
    assert scene.locator(".map-node").count() >= 68
    assert scene.locator(".edge").count() >= 86
    page.locator("[data-map-type=policy]").uncheck()
    page.locator("[data-map-type=nat]").uncheck()
    navigate(page, "Recentrer")
    page.locator(".device-node").first.click()
    assert "sélectionné" in page.locator("#map-selection").inner_text()
    navigate(page, "Tracer le chemin")
    page.locator("#map-canvas[data-status=delivered] .path-node").first.wait_for()
    for index, status in enumerate(
        [
            "delivered",
            "delivered",
            "unknown_binding",
            "delivered",
            "unknown_filter",
            "denied",
        ],
        1,
    ):
        page.locator("select[name=scenario]").select_option(index=index)
        navigate(page, "Tracer le chemin")
        page.locator(f"#map-canvas[data-status={status}] .path-node").first.wait_for()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    assert "LYS-010" in scene.text_content()
    assert scene.locator("[stroke-dasharray]").count()
    page.locator("#map-search").fill("FW-LYS-01")
    page.locator("#map-search").press("Enter")
    page.locator("#map-inspect").get_by_text(
        "Identifiant local · LYS-010", exact=False
    ).wait_for()
    navigate(page, "Fermer les détails")
    before = scene.get_attribute("transform")
    navigate(page, "Zoom avant")
    assert before != scene.get_attribute("transform")
    navigate(page, "Recentrer")
    area = page.locator("#map-canvas").bounding_box()
    before = scene.get_attribute("transform")
    page.mouse.move(area["x"] + 50, area["y"] + 110)
    page.mouse.down()
    page.mouse.move(area["x"] + 90, area["y"] + 120, steps=4)
    page.mouse.up()
    assert before != scene.get_attribute("transform")
    navigate(page, "Agrandir ou réduire la carte")
    assert page.locator("#map-shell.expanded").count() == 1
    navigate(page, "Agrandir ou réduire la carte")
    with page.expect_download() as exported:
        navigate(page, "Exporter le chemin")
    assert (
        json.loads(exported.value.path().read_text(encoding="utf-8"))["result"][
            "status"
        ]
        == "denied"
    )
    page.locator("select[name=scenario]").select_option(index=7)
    navigate(page, "Tracer le chemin")
    page.locator("#map-canvas[data-status=delivered]").wait_for()
    page.locator("#walk").check()
    walk = scene.text_content()
    assert (
        walk.index("1 · DNAT")
        < walk.index("2 · Route")
        < walk.index("3 · Policy ID 731")
        < walk.index("4 · SNAT")
    ), walk
    page.locator("select[name=scenario]").select_option(index=8)
    navigate(page, "Tracer le chemin")
    page.locator("#map-canvas[data-status=denied]").wait_for()
    assert (
        "lan-dmz0" in scene.text_content() and "Policy ID 412" in scene.text_content()
    )
    for index, status, texts in (
        (9, "delivered", ("Inter-VSYS", "ext-apps", "ext-users", "apps-web")),
        (10, "denied", ("Inter-VSYS", "apps-admin")),
        (11, "delivered", ("RD 10", "RD 0", "198.18.22.8")),
        (12, "denied", ("RD 10", "RD 20", "refusé")),
    ):
        page.locator("select[name=scenario]").select_option(index=index)
        navigate(page, "Tracer le chemin")
        page.locator(f"#map-canvas[data-status={status}]").wait_for()
        content = scene.text_content()
        for term in texts:
            assert term in content, (index, term, content)
    page.locator("select[name=scenario]").select_option(index=13)
    assert page.locator("#multipath").is_checked()
    navigate(page, "Tracer le chemin")
    page.locator("[data-branch='1']").wait_for()
    assert page.locator("[data-branch]").count() == 2
    navigate(page, "Topologie")
    assert scene.locator(".edge-route.traversed").count() == 3
    page.locator("[data-branch][data-outcome=denied]").click()
    page.locator("#map-canvas[data-status=denied]").wait_for()
    assert "FW-Ouest" in scene.text_content()
    with page.expect_download() as exported:
        navigate(page, "Exporter le chemin")
    packet = json.loads(exported.value.path().read_text(encoding="utf-8"))
    assert packet["result"]["status"] == "denied"
    assert len(packet["branches"]["current"]["paths"]) == 2
    page.locator("[data-branch][data-outcome=delivered]").click()
    assert "FW-Est" in scene.text_content()
    page.locator("#multipath").uncheck()
    navigate(page, "Tracer le chemin")
    page.locator("#map-canvas[data-status=ambiguous_route]").wait_for()
    assert page.locator("#path-options").is_hidden()
    page.locator("select[name=scenario]").select_option(index=3)
    page.locator("#multipath").check()
    navigate(page, "Tracer le chemin")
    page.locator("#path-options").get_by_text(
        "Résultats indéterminés", exact=False
    ).wait_for()
    page.locator("#multipath").uncheck()
    page.locator("select[name=scenario]").select_option(index=14)
    assert page.locator("#roundtrip").is_checked()
    navigate(page, "Tracer le chemin")
    page.locator("#return-options[data-verdict=asymmetric]").wait_for()
    navigate(page, "Retour")
    assert "Divergence" in scene.text_content() and "RTR-Sud" in scene.text_content()
    navigate(page, "Topologie")
    assert scene.locator(".divergent").count() == 1
    navigate(page, "Chemin")
    with page.expect_download() as downloaded:
        navigate(page, "Exporter le chemin")
    export = json.loads(downloaded.value.path().read_text(encoding="utf-8"))
    assert export["direction"] == "return"
    assert export["forward"]["return_analysis"]["path"] == export["result"]
    navigate(page, "Aller")
    assert "FW-Centre" in scene.text_content()
    page.locator("select[name=scenario]").select_option(index=15)
    navigate(page, "Tracer le chemin")
    page.locator("#return-options[data-verdict=symmetric]").wait_for()
    if page.locator("#return-device").is_visible():
        page.locator("#return-device").select_option("RTR-Sud")
        navigate(page, "Tracer le chemin")
        page.locator("#return-options[data-verdict=asymmetric]").wait_for()
    page.locator("select[name=scenario]").select_option(index=0)
    navigate(page, "Tracer le chemin")
    navigate(page, "Retour")
    assert (
        "Inverse du DNAT" in scene.text_content()
        and "Inverse du SNAT" in scene.text_content()
    )
    page.locator("select[name=scenario]").select_option(index=13)
    navigate(page, "Tracer le chemin")
    page.locator("[data-branch][data-outcome=denied]").click()
    assert page.locator("[data-direction=return]").is_disabled()
    assert page.locator("#return-options").get_attribute("data-verdict") == "unknown"
    page.locator("[data-branch][data-outcome=delivered]").click()
    navigate(page, "Retour")
    assert page.locator("#return-options").get_attribute("data-verdict") == "symmetric"
    page.locator("select[name=scenario]").select_option(index=16)
    navigate(page, "Tracer le chemin")
    page.locator("[data-return-branch='1']").wait_for()
    for i in range(2):
        page.locator("[data-branch]").nth(i).click()
        for j in range(2):
            option = page.locator("[data-return-branch]").nth(j)
            assert option.get_attribute("data-verdict") == (
                "symmetric" if i == j else "asymmetric"
            )
            option.click()
            assert ("Divergence" in scene.text_content()) == (i != j)
            assert ("FW-Centre" if j == 0 else "RTR-Sud") in scene.text_content()
    navigate(page, "Topologie")
    for verdict, count in (("symmetric", 2), ("asymmetric", 2), ("mixed", 1)):
        assert scene.locator(f'[data-return-verdict="{verdict}"]').count() == count
    page.locator("[data-return-branch='0']").click()
    with page.expect_download() as downloaded:
        navigate(page, "Exporter le chemin")
    saved = json.loads(downloaded.value.path().read_text(encoding="utf-8"))
    assert saved["selected"]["current"] == 1 and saved["returnSelected"]["current"] == 0
    pair = saved["branches"]["current"]["paths"][1]["return_paths"]["paths"][0]
    assert pair["verdict"] == "asymmetric" and pair["path"] == saved["result"]
    page.locator("select[name=scenario]").select_option(index=17)
    navigate(page, "Tracer le chemin")
    page.locator("[data-return-branch='1']").wait_for()
    page.locator("[data-branch='0']").click()
    page.locator("[data-return-branch='1']").click()
    assert (
        page.locator(".session-diagnostic").get_attribute("data-stateful") == "observed"
    )
    assert "Données fictives" in page.locator(".session-diagnostic").inner_text()
    assert "DEMO-REPLICATION" in page.locator(".session-diagnostic").inner_text()
    assert "Cluster · opérationnel" in page.locator(".session-diagnostic").inner_text()
    assert (
        "Configuration · synchronisée"
        in page.locator(".session-diagnostic").inner_text()
    )
    page.locator("select[name=scenario]").select_option(index=18)
    navigate(page, "Tracer le chemin")
    page.locator("[data-return-branch='1']").click()
    assert (
        page.locator(".session-diagnostic").get_attribute("data-stateful") == "blocked"
    )
    assert "DEMO-REFUS" in page.locator(".session-diagnostic").inner_text()
    assert "Réseau atteint" not in page.locator("#map-summary").inner_text()
    page.locator("#roundtrip").uncheck()
    navigate(page, "Tracer le chemin")
    page.locator("#map-canvas[data-status=delivered]").wait_for()
    assert page.locator("#return-options").is_hidden()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    for index, side in ((19, "server"), (20, "client")):
        page.locator("select[name=scenario]").select_option(index=index)
        navigate(page, "Tracer le chemin")
        panel = page.locator(f'[data-tls-side="{side}"][data-verdict="blocked"]')
        panel.wait_for()
        assert "Expiré le" in panel.inner_text()
        assert (
            "DEMO-" + side
            in page.locator("#tls-panel [data-tls-event=matched]").inner_text()
        )
        assert "Échec TLS" in page.locator("#map-summary").inner_text()
        assert page.locator("#map-view [stroke-dasharray]").count()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    navigate(page, "Conformité")
    assert "CM-8" in page.locator("#control-review").inner_text()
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
        with serve(lambda origin: site) as url:
            page.goto(url + "/index.html")
            for name, verdict, anchor in (
                ("Paris → Nantes", "Flux livré", "#carte"),
                ("Inter-VSYS", "Flux refusé", "#carte/vsys-refus"),
                ("BIG-IP TLS", "Échec TLS côté serveur", "#carte/tls"),
                ("HA · Refus", "Refus observé sur FW-HA-B", "#carte/ha-refus"),
            ):
                page.get_by_role("button", name=name, exact=True).click()
                page.locator(".tour-actions button").click()
                assert page.locator(".pathway b").last.text_content() == verdict
                assert (
                    page.locator(".tour-actions a").get_attribute("href")
                    == "demo/" + anchor
                )
            page.set_viewport_size({"width": 390, "height": 844})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.set_viewport_size({"width": 1440, "height": 920})
            page.goto(url + "/manuel/index.html")
            page.goto(url + "/compatibilite/index.html")
            page.locator("select").select_option("SSH")
            assert "FortiGate" in page.locator("article:visible").inner_text()
            page.locator("select").select_option("API")
            assert page.locator("article:visible").count() >= 6
            page.locator("input").fill("Azure")
            assert page.locator("article:visible").count() == 1
            page.set_viewport_size({"width": 390, "height": 844})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.set_viewport_size({"width": 1440, "height": 920})
            page.goto(url + "/demo/index.html")
            page.locator("[data-site='Lyon']").click()
            assert page.locator(".metrics strong").first.inner_text() == "1"
            page.locator("#scope-reset").click()
            page.locator("#scope-vendor").select_option("Fortinet")
            assert page.locator(".metrics strong").first.inner_text() != "0"
            page.locator("#scope-reset").click()
            assert page.locator("[data-cleanup]").count() == 3
            page.locator("[data-cleanup]:enabled").first.click()
            navigate(page, "Fermer")
            explore(page)
            assert not page.locator("#import").is_visible()
            page.locator("[name=candidate]").select_option(index=1)
            navigate(page, "Simuler")
            page.get_by_text("Refusé", exact=True).wait_for()
            print("PASS site, manuel, carte, démo et comparaison")
        with serve(
            lambda origin: app.create_app(Path(tmp) / "demo.sqlite", origin, True)
        ) as url:
            page.set_viewport_size({"width": 390, "height": 844})
            page.goto(url)
            explore(page)
            navigate(page, "Cartographie")
            with patch("return_path.MAX_TOTAL_PATHS", 1):
                page.locator("select[name=scenario]").select_option(index=16)
                navigate(page, "Tracer le chemin")
                page.locator("#return-options").get_by_text(
                    "Limite atteinte", exact=False
                ).wait_for()
                page.locator("[data-branch='1']").click()
                page.locator("#return-options").get_by_text(
                    "Aucun retour calculé", exact=False
                ).wait_for()
                assert not page.locator("[data-return-branch]").count()
            navigate(page, "Proposer une topologie")
            page.get_by_text("Ajouter un équipement du catalogue").click()
            page.locator("#catalog").select_option("fortinet-fortigate")
            page.locator("#asset").fill("FG-01")
            navigate(page, "Ajouter au JSON")
            assert "fortinet-fortigate" in page.locator("dialog textarea").input_value()
            for tech, fields in (
                ("palo-alto-panos", {"vsys": "vsys3", "virtual_router": "core"}),
                ("f5-bigip-ltm", {"route_domain": 0}),
            ):
                page.locator("#catalog").select_option(tech)
                page.locator("#asset").fill(tech)
                page.get_by_text("Contexte logique facultatif").click()
                page.locator("#chassis").fill("lab-" + tech)
                for key, value in fields.items():
                    page.locator("#" + key).fill(str(value))
                navigate(page, "Ajouter au JSON")
                profile = json.loads(page.locator("dialog textarea").input_value())[
                    "profiles"
                ][tech]
                for key, value in fields.items():
                    assert profile[key] == value
            navigate(page, "Fermer")
            print("PASS mobile, catalogue et suivi de chemin")
        password = secrets.token_urlsafe(24)
        with serve(
            lambda origin: app.create_app(Path(tmp) / "server.sqlite", origin)
        ) as url:
            with closing(app.connect(Path(tmp) / "server.sqlite")) as db, db:
                for role in (
                    "admin",
                    "inventory_manager",
                    "editor",
                    "reviewer",
                    "viewer",
                ):
                    identity.provision(db, role, role, password=password)
            page.set_viewport_size({"width": 1440, "height": 920})
            page.goto(url)
            for role in ("admin", "inventory_manager", "editor", "reviewer", "viewer"):
                page.locator("[name=username]").fill(role)
                page.locator("[name=password]").fill(password)
                navigate(page, "Connexion")
                page.locator("#logout").wait_for()
                if role == "admin":
                    navigate(page, "Revue des accès")
                    page.locator("#access-period [name=days]").fill("30")
                    navigate(page, "Actualiser la revue")
                    page.locator('#access-period [value="30"]').wait_for()
                    assert "inventory_manager" in page.locator("dialog").inner_text()
                    navigate(page, "Fermer")
                    page.locator("#registry-open").click()
                    navigate(page, "Fermer")
                    navigate(page, "Cartographie")
                    page.locator("#equipment-open").click()
                    page.locator("#equipment-add").click()
                    form = page.locator("#equipment-editor")
                    form.locator("[name=id]").fill("LAB")
                    form.locator("[name=site]").fill("Recette")
                    form.locator("[name=host]").fill("2001:db8::ab")
                    form.locator("[name=transport]").select_option("ssh")
                    assert form.locator("[name=port]").input_value() == "22"
                    form.locator("[name=technology]").select_option(
                        "fortinet-fortigate"
                    )
                    assert (
                        "disponible" in page.locator("#equipment-driver").inner_text()
                    )
                    navigate(page, "Enregistrer")
                    navigate(page, "Archiver")
                    navigate(page, "Restaurer")
                    page.get_by_role("button", name="Archiver", exact=True).wait_for()
                    page.locator("[data-equipment-edit]").click()
                    form.locator("[name=transport]").select_option("api")
                    assert form.locator("[name=port]").input_value() == "443"
                    navigate(page, "Enregistrer")
                    page.locator("#equipment-editor").wait_for(state="hidden")
                    navigate(page, "Historique")
                    page.locator("#equipment-history [data-revision='4']").wait_for()
                    assert (
                        "SSH → API" in page.locator("#equipment-history").inner_text()
                    )
                    navigate(page, "Fermer")
                    navigate(page, "Proposer une topologie")
                    page.locator("#equipment-prefill").select_option(index=1)
                    assert page.locator("#asset").input_value() == "LAB"
                    navigate(page, "Fermer")
                elif role == "inventory_manager":
                    page.locator("#registry-open").click()
                    page.locator("#equipment-add").wait_for()
                    navigate(page, "Fermer")
                    assert not page.locator("#import").is_visible()
                    navigate(page, "Cartographie")
                    assert not page.locator("#edit-topology").count()
                elif role == "editor":
                    navigate(page, "Importer")
                    page.locator("[name=kind]").select_option("fortigate")
                    page.locator("dialog [name=device]").fill("LAB")
                    page.locator("input[type=file]").set_input_files(
                        "fixtures/vendors/fortigate.conf"
                    )
                    page.locator("[name=note]").fill("Essai")
                    page.locator("dialog [name=ticket]").fill("CHG-2027/41")
                    page.locator("dialog [name=expires_on]").fill("2099-12-31")
                    navigate(page, "Préparer la comparaison")
                    page.locator("dialog #save").wait_for()
                    assert "Ticket · CHG-2027/41" in page.locator("dialog").inner_text()
                    assert not page.locator("[data-status=accepted]").count()
                    navigate(page, "Fermer")
                elif role == "reviewer":
                    navigate(page, "Changements")
                    assert "CHG-2027/41" in page.locator("tbody").inner_text()
                    navigate(page, "Examiner →")
                    assert "Ticket · CHG-2027/41" in page.locator("dialog").inner_text()
                    page.locator("[data-status=accepted]").click()
                    page.get_by_role("heading", name="Journal", exact=True).wait_for()
                    page.locator("[data-review='2']").click()
                    assert "2099-12-31" in page.locator("dialog").inner_text()
                    page.locator("#deployment [name=reference]").fill("DEP-41")
                    navigate(page, "Ajouter le justificatif")
                    page.locator("dialog").get_by_text("DEP-41", exact=False).wait_for()
                    navigate(page, "Fermer")
                else:
                    assert page.locator("#registry-count").inner_text() == "1"
                    page.locator("#scope-site").select_option("Recette")
                    page.locator("[data-card='LAB']").click()
                    assert page.locator("#equipment-search").input_value() == "LAB"
                    navigate(page, "Fermer")
                    navigate(page, "Règles")
                    assert page.locator("tbody tr").count() > 0
                    assert not page.locator("#import").is_visible()
                    assert not page.locator("#add").count()
                    navigate(page, "Cartographie")
                    page.locator("#equipment-open").click()
                    navigate(page, "Historique")
                    assert not page.locator(
                        "#equipment-add, [data-equipment-edit]"
                    ).count()
                    assert (
                        "2001:db8::ab" in page.locator("#equipment-list").inner_text()
                    )
                    navigate(page, "Fermer")
                navigate(page, "Déconnexion")
                page.locator("[name=username]").wait_for()
            print("PASS import, décision séparée et consultation")
        target = Path(tmp) / "events.sqlite"
        args = lab.setup_lab(target)
        with closing(app.connect(target)) as db, db:
            identity.provision(db, "reader", "viewer", password=password)
            identity.provision(db, "operator", "admin", password=password)
            # La proposition fictive modifie la première décision du flux de test.
            rules = app.api(db, "state", {}, "reader", "viewer")["rules"]
            rule = next(
                r for r in rules if r["device"] == "FW-PAR-01" and r["id"] == "PAR-001"
            )
            rule["action"] = "deny"
            proposal = app.api(
                db,
                "propose",
                {
                    "base": 1,
                    "kind": "json",
                    "replace": True,
                    "note": "Test candidat",
                    "text": json.dumps(rules),
                },
                "operator",
                "admin",
            )["id"]
        with serve(lambda origin: app.create_app(target, origin)) as url:
            page.goto(url)
            page.locator("[name=username]").fill("reader")
            page.locator("[name=password]").fill(password)
            navigate(page, "Connexion")
            navigate(page, "Simulateur")
            page.locator("select[name=device]").select_option("FW-PAR-01")
            page.locator("[name=src]").fill("10.10.1.5")
            page.locator("[name=dst]").fill("10.20.0.10")
            page.locator("[name=port]").fill("443")
            page.locator("[name=candidate]").select_option(str(proposal))
            navigate(page, "Simuler")
            page.locator("#result").get_by_text("Autorisé", exact=True).wait_for()
            page.locator("#result").get_by_text("Refusé", exact=True).wait_for()
            result = page.locator("#result").inner_text()
            assert "Version active" in result and "Proposition" in result
            with closing(app.connect(target)) as db:
                status = db.execute(
                    "SELECT status FROM versions WHERE id=?", (proposal,)
                ).fetchone()[0]
                assert status == "pending"
            print("PASS comparaison active et proposition avant décision")
            navigate(page, "Cartographie")
            args.syslog.write_text(
                lab.log(lab.failure(lab.BACK), lab.signal()), encoding="utf-8"
            )
            assert lab.tls_watch.poll(args) == 2
            navigate(page, "Alertes TLS")
            navigate(page, "Tracer ce flux")
            page.locator("#map-canvas[data-status=tls_blocked]").wait_for()
            assert "X.509 10" in page.locator("#tls-panel").inner_text()
            assert page.locator("[name=src_port]").input_value() == "51234"
            page.locator("[name=src_port]").fill("51235")
            assert not page.locator("[name=tls_event]").input_value()
            navigate(page, "Équipements")
            assert not page.locator(
                "[data-equipment-tls], [data-device-test], [data-device-collect], [data-device-schedule]"
            ).count()
            navigate(page, "Fermer")
            navigate(page, "Déconnexion")
            page.locator("[name=username]").fill("operator")
            page.locator("[name=password]").fill(password)
            navigate(page, "Connexion")
            navigate(page, "Cartographie")
            navigate(page, "Équipements")
            page.locator("[data-device-test]").click()
            action = page.locator("#equipment-device-action")
            action.locator("[name=secret]").fill("fake-key")
            with patch("connectors.Client.request", return_value=b'{"items":[]}'):
                action.locator('[type="submit"]').click()
                action.locator('[data-status="success"]').wait_for()
            assert not action.locator("[name=secret]").input_value()
            page.locator("[data-device-collect]").click()
            action.locator("[name=secret]").fill("fake-key")
            action.locator("[name=virtuals]").fill("/Common/web")
            with patch(
                "connectors.Client.request",
                side_effect=ValueError("Réponse HTTPS non acceptée (403)."),
            ):
                action.locator('[type="submit"]').click()
                action.locator('[data-status="error"]').wait_for()
            assert "HTTP 403" in action.inner_text()
            assert "fake-key" not in action.inner_text()
            page.locator("[data-device-schedule]").click()
            schedule = page.locator("#equipment-schedule")
            schedule.locator("[name=secret]").fill("test-schedule-secret")
            schedule.locator("[name=config_enabled]").check()
            schedule.locator("[name=config_minutes]").fill("30")
            schedule.locator("[name=vip_list]").fill("/Common/web")
            schedule.locator("[name=routes_enabled]").check()
            schedule.locator("[name=routes_minutes]").fill("15")
            schedule.locator("[name=gateway_list]").fill("10.0.0.1 = R1")
            schedule.locator('[type="submit"]').click()
            page.get_by_text("Identifiants enregistrés.", exact=False).wait_for()
            page.locator("#equipment-schedule-cancel").click()
            page.locator("[data-device-schedule]").click()
            schedule = page.locator("#equipment-schedule")
            assert schedule.locator("[name=config_enabled]").is_checked()
            assert schedule.locator("[name=routes_enabled]").is_checked()
            assert schedule.locator("[name=config_minutes]").input_value() == "30"
            assert schedule.locator("[name=routes_minutes]").input_value() == "15"
            assert schedule.locator("[name=vip_list]").input_value() == "/Common/web"
            assert (
                schedule.locator("[name=gateway_list]").input_value() == "10.0.0.1 = R1"
            )
            assert not schedule.locator("[name=secret]").input_value()
            page.locator("[data-device-test]").click()
            action = page.locator("#equipment-device-action")
            assert action.locator("[name=use_saved]").is_checked()
            assert action.locator("[name=secret]").is_disabled()
            with patch("connectors.Client.request", return_value=b'{"items":[]}'):
                action.locator('[type="submit"]').click()
                action.locator('[data-status="success"]').wait_for()
            assert "test-schedule-secret" not in action.inner_text()
            page.locator("[data-device-schedule]").click()
            schedule = page.locator("#equipment-schedule")
            schedule.locator("[name=clear]").check()
            assert not schedule.locator("[name=config_enabled]").is_checked()
            assert not schedule.locator("[name=routes_enabled]").is_checked()
            schedule.locator('[type="submit"]').click()
            page.get_by_text("Aucun secret enregistré", exact=False).wait_for()
            print("PASS identifiants, planification et réutilisation ponctuelle")
            page.locator("[data-equipment-tls]").click()
            form = page.locator("#equipment-tls-config")
            form.locator("[name=mode]").select_option("syslog")
            file_path = Path(form.locator("#tls-file-label code").inner_text())
            assert file_path.is_absolute()
            file_path.parent.mkdir(parents=True, exist_ok=True)
            file_path.write_text(lab.log(lab.failure()), encoding="utf-8")
            form.locator("[name=hostname]").fill("lb01")
            form.locator("[name=enabled]").check()
            navigate(page, "Enregistrer la collecte")
            page.locator(
                "#equipment-tls-config[data-saved=true] [name=enabled]:checked"
            ).wait_for()
            assert tls_runner.tick(target, tls_settings.run)
            navigate(page, "Actualiser")
            page.locator("#equipment-tls-config").get_by_text(
                "lignes retenues : 1", exact=False
            ).wait_for()
            form = page.locator("#equipment-tls-config")
            assert form.locator("[name=hostname]").input_value() == "lb01"
            page.locator("#equipment-tls-test").click()
            page.locator("#equipment-tls-result [data-status=success]").wait_for()
            page.locator("#equipment-tls-now").click()
            page.locator("#equipment-tls-result").get_by_text(
                "Événements ajoutés", exact=False
            ).wait_for()
            form.locator("[name=enabled]").uncheck()
            navigate(page, "Enregistrer la collecte")
            page.locator(
                "#equipment-tls-config[data-saved=false] [name=enabled]:not(:checked)"
            ).wait_for()
            print("PASS journal TLS, SNAT et configuration de collecte depuis la fiche")
        browser.close()
        assert not errors, errors


if __name__ == "__main__":
    check()
