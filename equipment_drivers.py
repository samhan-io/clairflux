# SPDX-License-Identifier: GPL-3.0-only
"""Capacités du registre, distinctes des simples fiches du catalogue."""

EQUIPMENT_DRIVERS = {
    "fortinet-fortigate": ("fortigate", "fortiroutes"),
    "fortinet-fortimanager": ("fortimanager",),
    "palo-alto-panos": ("panos", "panroutes"),
    "palo-alto-panorama": ("panos", "panroutes"),
    "f5-bigip-ltm": ("bigip",),
    "stormshield-sns": ("stormshield", "snsroutes"),
    "cisco-ios-xe": ("ios",),
}


def transports():
    result = {key: ["api"] for key in EQUIPMENT_DRIVERS}
    result["fortinet-fortigate"].append("ssh")
    return result
