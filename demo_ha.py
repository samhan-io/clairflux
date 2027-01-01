# SPDX-License-Identifier: GPL-3.0-only
"""Relevés fictifs de la démonstration, jamais issus d'un équipement."""

import stateful


def evidence(devices, now, data):
    if (
        data.get("src") not in ("198.18.55.5", "198.18.55.6")
        or data.get("dst") != "198.18.56.10"
    ):
        return None
    if not {"FW-HA-A", "FW-HA-B"}.issubset(devices):
        return None
    timestamp = now.isoformat()
    flow = {
        "src": "198.18.55.5",
        "dst": "198.18.56.10",
        "src_port": 51000,
        "port": 443,
        "proto": "tcp",
    }
    reverse = {
        "src": flow["dst"],
        "dst": flow["src"],
        "src_port": 443,
        "port": 51000,
        "proto": "tcp",
    }
    return stateful.normalize(
        {
            "clusters": [
                {
                    "id": "HA-DEMO",
                    "vendor": "Démo fictive",
                    "mode": "actif-actif",
                    "members": ["FW-HA-A", "FW-HA-B"],
                }
            ],
            "observations": [
                {
                    "device": "FW-HA-B",
                    "kind": "cluster_healthy",
                    "observed_at": timestamp,
                },
                {
                    "device": "FW-HA-B",
                    "peer": "FW-HA-A",
                    "kind": "config_synced",
                    "observed_at": timestamp,
                },
                {
                    "device": "FW-HA-A",
                    "kind": "replicated",
                    "peer": "FW-HA-B",
                    "flow": flow,
                    "observed_at": timestamp,
                    "ref": "DEMO-REPLICATION",
                },
                {
                    "device": "FW-HA-B",
                    "kind": "replicated",
                    "peer": "FW-HA-A",
                    "flow": flow,
                    "observed_at": timestamp,
                    "ref": "DEMO-REPLICATION",
                },
                {
                    "device": "FW-HA-B",
                    "kind": "deny",
                    "flow": {**reverse, "dst": "198.18.55.6"},
                    "observed_at": timestamp,
                    "ref": "DEMO-REFUS",
                },
            ],
        },
        devices,
    )
