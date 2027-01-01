# SPDX-License-Identifier: GPL-3.0-only
"""Vérification navigateur de l'alerte d'échéance TLS avec réponse simulée."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory

from playwright.sync_api import expect, sync_playwright

import app
from tools.browser import serve


def check():
    with TemporaryDirectory() as tmp, sync_playwright() as pw:
        application = app.create_app(
            Path(tmp) / "demo.sqlite", "http://127.0.0.1:19872", True
        )
        with serve(application, 19872) as url:
            browser = pw.chromium.launch()
            page = browser.new_page()
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))

            warn = [True]

            def inject(route):
                response = route.fetch()
                payload = response.json()

                def change(value):
                    if isinstance(value, dict):
                        tls = value.get("tls")
                        if isinstance(tls, dict):
                            for leg in (tls.get("client"), tls.get("server")):
                                if isinstance(leg, dict):
                                    leg["expires_soon"] = warn[0]
                        for item in value.values():
                            change(item)
                    elif isinstance(value, list):
                        for item in value:
                            change(item)

                change(payload)
                route.fulfill(response=response, body=json.dumps(payload))

            page.route("**/api/trace", inject)
            page.goto(url)
            page.get_by_role("button", name="Cartographie", exact=True).first.click()
            page.locator("select[name=scenario]").select_option(index=19)
            page.get_by_role(
                "button", name="Tracer le chemin", exact=True
            ).first.click()
            expect(page.locator("[data-tls-expiry-warning=true]")).to_have_count(2)
            assert (
                "Certificat bientôt expiré" in page.locator("#tls-panel").inner_text()
            )
            assert (
                "Certificat bientôt expiré" in page.locator("#map-view").text_content()
            )
            assert (
                "Certificat bientôt expiré"
                in page.locator("#trace-result").text_content()
            )
            warn[0] = False
            page.get_by_role(
                "button", name="Tracer le chemin", exact=True
            ).first.click()
            expect(page.locator("[data-tls-expiry-warning=true]")).to_have_count(0)
            assert not errors, errors
            browser.close()


if __name__ == "__main__":
    check()
    print("PASS affichage des échéances TLS")
