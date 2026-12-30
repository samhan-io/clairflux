# SPDX-License-Identifier: GPL-3.0-only
"""Observer une session TCP/UDP exacte via les API de lecture."""

import json
import re
from datetime import UTC, datetime
from ipaddress import ip_address
from urllib.parse import urlencode
from xml.etree.ElementTree import ParseError

from defusedxml.common import DefusedXmlException
from defusedxml.ElementTree import fromstring

from vendors import check, fields, unique

PROTOCOLS = {"tcp": 6, "udp": 17}
MAX_OBSERVATIONS = 256


def _ip(value):
    check(isinstance(value, str) and "%" not in value, "Adresse IP littérale attendue.")
    address = ip_address(value)
    check(not address.is_unspecified and not address.is_multicast)
    return address


def _options(options, scope_key, default_scope, optional=""):
    fields(options, "flow", f"{scope_key} {optional}")
    flow = options["flow"]
    fields(flow, "src dst proto port src_port")
    src, dst = _ip(flow["src"]), _ip(flow["dst"])
    check(src.version == dst.version and flow["proto"] in tuple(PROTOCOLS))
    for key in ("port", "src_port"):
        check(type(flow[key]) is int and 1 <= flow[key] <= 65535)
    scope = options.get(scope_key, default_scope)
    check(isinstance(scope, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,63}", scope))
    return {**flow, "src": str(src), "dst": str(dst)}, scope


def _ref(value):
    if type(value) is int:
        value = str(value)
    check(isinstance(value, str) and re.fullmatch(r"[0-9]{1,20}", value))
    return value


def _fortigate(client, options):
    flow, vdom = _options(options, "vdom", "root")
    check(
        isinstance(client.secret, str)
        and re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", client.secret)
    )
    query = urlencode({"vdom": vdom})
    raw = client.request(
        "GET",
        f"/api/v2/monitor/firewall/session?{query}",
        headers={
            "Accept": "application/json",
            "Authorization": f"Bearer {client.secret}",
        },
    )
    envelope = json.loads(raw, object_pairs_hook=unique)
    check(
        isinstance(envelope, dict)
        and envelope.get("status") == "success"
        and envelope.get("vdom") == vdom
        and isinstance(envelope.get("results"), list),
        "Relevé de sessions FortiOS invalide ou VDOM différent.",
    )
    for row in envelope["results"]:
        check(isinstance(row, dict))
        if (
            row.get("vdom", vdom) != vdom
            or row.get("proto") != PROTOCOLS[flow["proto"]]
        ):
            continue
        if row.get("sport") != flow["src_port"] or row.get("dport") != flow["port"]:
            continue
        if (
            str(_ip(row.get("src"))) == flow["src"]
            and str(_ip(row.get("dst"))) == flow["dst"]
        ):
            yield flow, _ref(row.get("session_id"))


def _panos(client, options):
    flow, vsys = _options(options, "vsys", "vsys1", "target")
    filters = {
        "source": flow["src"],
        "destination": flow["dst"],
        "source-port": flow["src_port"],
        "destination-port": flow["port"],
        "protocol": PROTOCOLS[flow["proto"]],
        "vsys-name": vsys,
        "type": "flow",
        "state": "active",
    }
    terms = "".join(f"<{key}>{value}</{key}>" for key, value in filters.items())
    query = {
        "type": "op",
        "cmd": f"<show><session><all><filter>{terms}</filter></all></session></show>",
    }
    if "target" in options:
        serial = options["target"]
        check(isinstance(serial, str) and re.fullmatch(r"[A-Za-z0-9-]{1,64}", serial))
        query["target"] = serial
    raw = client.request(
        "GET", f"/api/?{urlencode(query)}", headers={"X-PAN-KEY": client.secret}
    )
    try:
        root = fromstring(raw, forbid_dtd=True)
    except ParseError, DefusedXmlException:
        raise ValueError("Réponse XML de sessions invalide.") from None
    check(root.tag == "response" and root.get("status") == "success")
    check(len(root) == 1 and root[0].tag == "result")
    result = root[0]
    for entry in result:
        check(entry.tag == "entry", "Réponse PAN-OS non structurée.")
        values = {}
        for field in entry:
            check(field.tag not in values)
            values[field.tag] = (field.text or "").strip()
        # Un filtre demandé au constructeur ne prouve pas sa prise en compte.
        for aliases in (
            ("sport", "source-port"),
            ("dport", "destination-port"),
            ("proto", "protocol"),
        ):
            check(any(key in values for key in aliases), "Session PAN-OS incomplète.")
        check({"idx", "source", "dst", "state"} <= values.keys())
        if values["state"].lower() != "active":
            continue
        if (
            str(_ip(values["source"])) != flow["src"]
            or str(_ip(values["dst"])) != flow["dst"]
        ):
            continue
        for xml_key, expected in {
            "sport": flow["src_port"],
            "dport": flow["port"],
            "proto": PROTOCOLS[flow["proto"]],
            "source-port": flow["src_port"],
            "destination-port": flow["port"],
            "protocol": PROTOCOLS[flow["proto"]],
            "vsys-name": vsys,
        }.items():
            check(
                xml_key not in values or values[xml_key] == str(expected),
                "Filtre PAN-OS incohérent.",
            )
        yield flow, _ref(values["idx"])


DRIVERS = {"fortigate": _fortigate, "panos": _panos}


def fetch(client, kind, options):
    """Retourner les sessions observées. Une liste vide ne prouve aucune absence."""
    check(kind in DRIVERS, "Collecteur de sessions indisponible.")
    observations = []
    seen = set()
    stamp = None
    for flow, ref in DRIVERS[kind](client, options):
        if ref in seen:
            continue
        check(len(observations) < MAX_OBSERVATIONS, "Trop de sessions correspondantes.")
        if stamp is None:
            stamp = datetime.now(UTC).isoformat()
        seen.add(ref)
        observations.append(
            {
                "device": client.device,
                "observed_at": stamp,
                "kind": "session",
                "flow": flow,
                "ref": ref,
            }
        )
    return observations
