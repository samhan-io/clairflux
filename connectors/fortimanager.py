# SPDX-License-Identifier: GPL-3.0-only
"""Lecture de la CMDB d’un FortiGate géré via le proxy FortiManager."""

import json
import re
from itertools import count

from connectors import fortigate
from vendors import unique

PROXY = "sys/proxy/json"
TARGET_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}")
CMDB_RESOURCE = re.compile(
    r"/api/v2/cmdb/firewall(?:\.service)?/[a-z0-9]+"
    r"\?vdom=[A-Za-z0-9_.-]+&start=[0-9]+&count=[0-9]+"
)


def _error(message):
    return ValueError(f"FortiManager : {message}")


def _single_success(items, scope):
    """Exige un résultat unique et un code RPC entier égal à zéro."""
    if not isinstance(items, list) or len(items) != 1 or not isinstance(items[0], dict):
        raise _error(f"enveloppe invalide pour {scope}")
    result = items[0]
    status = result.get("status")
    code = status.get("code") if isinstance(status, dict) else None
    if type(code) is not int:
        raise _error(f"statut absent ou invalide pour {scope}")
    if code != 0:
        raise _error(f"échec pour {scope} (code {code})")
    return result


class _Proxy:
    """Adapte les lectures CMDB FortiGate au transport JSON-RPC FortiManager."""

    def __init__(self, client, adom, device_name):
        self.client = client
        self.device = client.device
        self.secret = client.secret
        self.device_name = device_name
        self.target = f"adom/{adom}/device/{device_name}"
        self.ids = count(1)

    def request(self, method, path, headers, body=None):
        if method != "GET" or body is not None or not CMDB_RESOURCE.fullmatch(path):
            raise _error("seules les lectures CMDB des tables de filtrage sont admises")
        request_id = next(self.ids)
        payload = {
            "id": request_id,
            "method": "exec",
            "params": [
                {
                    "url": PROXY,
                    "data": {
                        "target": [self.target],
                        "action": "get",
                        "resource": path,
                    },
                }
            ],
        }
        raw = self.client.request(
            "POST",
            "/jsonrpc",
            headers={**headers, "Content-Type": "application/json"},
            body=json.dumps(payload).encode(),
        )
        try:
            reply = json.loads(raw, object_pairs_hook=unique)
        except ValueError, RecursionError:
            raise _error("réponse JSON invalide") from None
        if (
            not isinstance(reply, dict)
            or type(reply.get("id")) is not int
            or reply["id"] != request_id
            or reply.get("error") is not None
        ):
            raise _error("réponse JSON-RPC invalide")
        result = _single_success(reply.get("result"), "le proxy")
        if result.get("url") not in (PROXY, "/" + PROXY):
            raise _error("URL du proxy incohérente")
        target = _single_success(result.get("data"), "le FortiGate géré")
        response = target.get("response")
        if target.get("target") != self.device_name or not isinstance(response, dict):
            raise _error("cible ou enveloppe CMDB incohérente")
        # Le collecteur FortiGate vérifie la réponse CMDB et sa pagination.
        return json.dumps(response).encode()


def fetch(client, options):
    """Collecte un FortiGate, un VDOM et éventuellement un trajet d’interfaces."""
    if not isinstance(options, dict):
        raise _error("options invalides")
    cmdb_options = options.copy()
    adom = cmdb_options.pop("adom", "root")
    device_name = cmdb_options.pop("device_name", None)
    if not isinstance(adom, str) or not TARGET_NAME.fullmatch(adom):
        raise _error("option adom invalide")
    if not isinstance(device_name, str) or not TARGET_NAME.fullmatch(device_name):
        raise _error("option device_name absente ou invalide")
    return fortigate.fetch(_Proxy(client, adom, device_name), cmdb_options)
