# SPDX-License-Identifier: GPL-3.0-only
"""Diagnostics sûrs pour les essais de connexion et les collectes HTTPS."""

import http.client
import socket
import ssl
from urllib.error import URLError

_MESSAGES = {
    401: (
        "Authentification refusée par l’équipement.",
        "Vérifiez le compte et le secret API.",
    ),
    403: (
        "Accès interdit par l’équipement.",
        "Vérifiez les droits de lecture du compte API.",
    ),
    404: (
        "Interface API introuvable.",
        "Vérifiez le modèle, la version et le chemin API du connecteur.",
    ),
    429: (
        "Limite de requêtes atteinte.",
        "Réessayez après le délai imposé par l’équipement.",
    ),
    500: (
        "Erreur interne de l’équipement.",
        "Consultez son journal système et son état de santé.",
    ),
    502: (
        "Réponse invalide du relais ou de l’équipement.",
        "Vérifiez le chemin réseau et le service API.",
    ),
    503: (
        "API de l’équipement indisponible.",
        "Vérifiez le service d’administration et réessayez.",
    ),
}


def diagnostic(exc):
    """Retourner un message vérifiable sans inclure URL, réponse ou paramètres secrets."""
    details = []
    stage = "api"
    status = getattr(exc, "status", None)
    if status is None:
        status = getattr(exc, "code", None)
    if (
        isinstance(status, int)
        and not isinstance(status, bool)
        and 100 <= status <= 599
    ):
        stage = "http"
        message, hint = _MESSAGES.get(
            status,
            (
                f"L’équipement a répondu HTTP {status}.",
                "Vérifiez le service API et ses journaux.",
            ),
        )
        details.append(f"Code HTTP {status}")
    elif isinstance(exc, ssl.SSLCertVerificationError):
        stage, message, hint = (
            "tls",
            "Le certificat HTTPS de gestion n’a pas pu être vérifié.",
            "Vérifiez son nom, sa chaîne et l’autorité de certification configurée.",
        )
        code = getattr(exc, "verify_code", None)
        if type(code) is int:
            labels = {
                9: "Certificat pas encore valide",
                10: "Certificat expiré dans la chaîne",
                18: "Certificat autosigné",
                19: "Chaîne autosignée",
                20: "Émetteur introuvable",
                62: "Nom DNS incompatible",
                64: "Adresse IP incompatible",
            }
            details.append(f"X.509 {code} · " + labels.get(code, "Échec de validation"))
    elif isinstance(exc, ssl.SSLError):
        stage, message, hint = (
            "tls",
            "La négociation TLS avec l’API a échoué.",
            "Vérifiez la version TLS et le certificat HTTPS de gestion.",
        )
    elif isinstance(exc, (TimeoutError, socket.timeout)):
        stage, message, hint = (
            "network",
            "La connexion à l’API a dépassé le délai.",
            "Vérifiez la joignabilité, le port HTTPS et la charge de l’équipement.",
        )
    elif isinstance(exc, socket.gaierror):
        stage, message, hint = (
            "dns",
            "Le nom de l’équipement n’a pas pu être résolu.",
            "Vérifiez le nom configuré et les serveurs DNS du système.",
        )
    elif isinstance(exc, ConnectionRefusedError):
        stage, message, hint = (
            "network",
            "L’équipement a refusé la connexion HTTPS.",
            "Vérifiez l’adresse, le port et l’activation de l’API.",
        )
    elif isinstance(
        exc, (ConnectionResetError, BrokenPipeError, http.client.RemoteDisconnected)
    ):
        stage, message, hint = (
            "network",
            "La connexion a été interrompue par l’équipement.",
            "Vérifiez le service API et sa journalisation.",
        )
    elif isinstance(exc, URLError):
        reason = exc.reason
        nested = diagnostic(reason) if isinstance(reason, BaseException) else None
        if nested:
            return nested
        stage, message, hint = (
            "network",
            "La connexion au service API a échoué.",
            "Vérifiez le DNS, le port HTTPS et le routage vers l’équipement.",
        )
    elif isinstance(exc, http.client.HTTPException):
        stage, message, hint = (
            "http",
            "La réponse HTTP de l’équipement est incomplète ou mal formée.",
            "Vérifiez la version de l’API et les journaux de l’équipement.",
        )
    elif isinstance(exc, ValueError):
        text = str(exc)
        stage = "validation"
        message = "La réponse ou la configuration n’a pas passé la validation."
        hint = (
            "Vérifiez la compatibilité du connecteur et la configuration enregistrée."
        )
        if text in {
            "SNS : authentification SERVERD refusée.",
            "SNS : slot actif illisible ou non synchronisé.",
            "SNS : fermeture de session impossible.",
            "PAN-OS : lecture de la configuration active refusée.",
            "PAN-OS : résultat XML absent ou inattendu.",
            "PAN-OS : système virtuel demandé introuvable.",
            "PAN-OS : réponse XML invalide.",
            "FortiGate : VDOM demandé absent.",
            "FortiGate : réponse CMDB invalide.",
            "BIG-IP : réponse iControl REST invalide.",
            "BIG-IP : Route Domain demandé introuvable.",
            "BIG-IP : VIP demandée introuvable.",
            "Configuration de Route Domain incomplète.",
            "Politique vide ou équipement incohérent.",
            "Politique modifiée pendant la collecte.",
            "Fiche équipement modifiée ou révision invalide.",
            "Le VDOM demandé ne correspond pas au contexte déclaré.",
            "Le VSYS demandé ne correspond pas au contexte déclaré.",
            "Paire de zones différente de la projection déclarée.",
            "Relevé iControl REST des journaux hors format.",
        }:
            message = text
        if "Réponse HTTPS non acceptée (" in text and text.endswith(")."):
            try:
                code = int(
                    text.removeprefix("Réponse HTTPS non acceptée (").removesuffix(").")
                )
            except ValueError:
                pass
            else:
                if 100 <= code <= 599:
                    stage = "http"
                    message, hint = _MESSAGES.get(
                        code,
                        (
                            f"L’équipement a répondu HTTP {code}.",
                            "Vérifiez le service API et ses journaux.",
                        ),
                    )
                    details.append(f"Code HTTP {code}")
    else:
        stage, message, hint = (
            "internal",
            "Une erreur interne a interrompu l’opération.",
            "Vérifiez les journaux du serveur et les paramètres de la fiche.",
        )
    return {
        "ok": False,
        "stage": stage,
        "message": message,
        "hint": hint,
        "details": details,
    }
