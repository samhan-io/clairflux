# SPDX-License-Identifier: GPL-3.0-only
"""Moteur hors ligne pour des règles IPv4/IPv6 ordonnées par équipement."""

import re
from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network

MAX_RULES = 1000
FIELDS = (
    "device",
    "id",
    "src",
    "dst",
    "proto",
    "port",
    "action",
    "enabled",
    "log",
    "owner",
)
ANY_NETWORK = IPv4Network("0.0.0.0/0")
ANY6 = IPv6Network("::/0")
ANY_PORTS = (1, 65535)
PORT_PATTERN = re.compile(r"[0-9]{1,5}(?:-[0-9]{1,5})?")
PREFIX_PATTERN = re.compile(r"[0-9]{1,3}")


def _label(value, name, allow_empty=False):
    if not isinstance(value, str):
        raise ValueError(f"{name} doit être un texte.")
    value = value.strip()
    if not value and not allow_empty:
        raise ValueError(f"{name} ne peut pas être vide.")
    if value and (len(value) > 160 or not value.isprintable()):
        raise ValueError(f"{name} doit contenir au plus 160 caractères imprimables.")
    return value


def _choice(value, choices, name):
    value = _label(value, name).lower()
    if value not in choices:
        raise ValueError(f"{name} doit valoir {' ou '.join(choices)}.")
    return value


def _network(value, name):
    value = _label(value, name).lower()
    if value == "any":
        return ANY_NETWORK
    if value == "any6":
        return ANY6
    if "%" in value:
        raise ValueError("Identifiant de zone non pris en charge.")
    _, separator, prefix = value.partition("/")
    if separator and not PREFIX_PATTERN.fullmatch(prefix):
        raise ValueError(
            f"{name} doit être une adresse IPv4 ou un réseau IPv4/IPv6 en notation CIDR."
        )
    try:
        return ip_network(value, strict=False)
    except ValueError:
        raise ValueError(
            f"{name} doit être une adresse IPv4, un réseau IPv4/IPv6 en notation CIDR ou any."
        ) from None


def _ports(value):
    value = _label(value, "port").lower()
    if value == "any":
        return ANY_PORTS
    if not PORT_PATTERN.fullmatch(value):
        raise ValueError(
            "port doit valoir any, un numéro ou une plage (par exemple 80-443)."
        )
    first, separator, last = value.partition("-")
    first = int(first)
    last = int(last) if separator else first
    if not 1 <= first <= last <= 65535:
        raise ValueError(
            "Les ports doivent être compris entre 1 et 65535 et la plage doit être croissante."
        )
    return first, last


def _format_ports(ports):
    if ports == ANY_PORTS:
        return "any"
    first, last = ports
    return str(first) if first == last else f"{first}-{last}"


def _flag(value, name):
    if type(value) is not bool:
        raise ValueError(f"{name} doit être un booléen (true ou false).")
    return value


def origin_fields(row):
    """Conserver les références explicites sans calculer de numéro depuis l’ordre local."""
    if "origin" not in row:
        return {}
    raw = row["origin"]
    if (
        not isinstance(raw, dict)
        or "vendor" not in raw
        or raw.keys() - {"vendor", "number", "ref"}
    ):
        raise ValueError("Origine de règle invalide.")
    origin = {k: _label(v, k) for k, v in raw.items()}
    if "number" in origin and not re.fullmatch(r"[0-9]{1,20}", origin["number"]):
        raise ValueError("Numéro constructeur invalide.")
    return {"origin": origin}


def decision_for(rule):
    return {"action": rule["action"], "id": rule["id"], **origin_fields(rule)}


def normalize(rules):
    """Valide et copie les règles, en conservant leur ordre dans le fichier."""
    if not isinstance(rules, list):
        raise ValueError("Les règles doivent être fournies sous forme de liste.")
    if len(rules) > MAX_RULES:
        raise ValueError(f"Le fichier peut contenir au plus {MAX_RULES} règles.")
    normalized = []
    seen = set()
    for row, rule in enumerate(rules, start=1):
        if not isinstance(rule, dict):
            raise ValueError(f"Règle {row} : un objet est attendu.")
        missing = [field for field in FIELDS if field not in rule]
        if missing:
            raise ValueError(f"Règle {row} : champs manquants ({', '.join(missing)}).")
        try:
            device = _label(rule["device"], "device")
            rule_id = _label(rule["id"], "id")
            if (device, rule_id) in seen:
                raise ValueError(
                    f"L’identifiant {rule_id} est déjà utilisé sur {device}."
                )
            source = _network(rule["src"], "src")
            destination = _network(rule["dst"], "dst")
            if source.version != destination.version:
                if rule["src"].strip().lower() == "any":
                    source = ANY6
                elif rule["dst"].strip().lower() == "any":
                    destination = ANY6
                else:
                    raise ValueError("Mélange IPv4 et IPv6 impossible.")
            normalized.append(
                {
                    "device": device,
                    "id": rule_id,
                    **origin_fields(rule),
                    "src": "any"
                    if source == ANY_NETWORK
                    else "any6"
                    if source == ANY6
                    else str(source),
                    "dst": "any"
                    if destination == ANY_NETWORK
                    else "any6"
                    if destination == ANY6
                    else str(destination),
                    "proto": _choice(rule["proto"], ("tcp", "udp", "any"), "proto"),
                    "port": _format_ports(_ports(rule["port"])),
                    "action": _choice(rule["action"], ("allow", "deny"), "action"),
                    "enabled": _flag(rule["enabled"], "enabled"),
                    "log": _flag(rule["log"], "log"),
                    "owner": _label(rule["owner"], "owner", allow_empty=True),
                }
            )
        except ValueError as error:
            raise ValueError(f"Règle {row} : {error}") from None
        seen.add((device, rule_id))
    return normalized


@dataclass(frozen=True)
class _Match:
    source: IPv4Network | IPv6Network
    destination: IPv4Network | IPv6Network
    protocol: str
    ports: tuple[int, int]

    @classmethod
    def from_rule(cls, rule):
        """Compile les critères d’une règle déjà normalisée."""
        return cls(
            _network(rule["src"], "src"),
            _network(rule["dst"], "dst"),
            rule["proto"],
            _ports(rule["port"]),
        )

    def covers(self, other):
        """Indique si un seul critère antérieur couvre tous les flux de l’autre."""
        return (
            self.source.version == other.source.version
            and self.protocol in ("any", other.protocol)
            and self.ports[0] <= other.ports[0] <= other.ports[1] <= self.ports[1]
            and other.source.subnet_of(self.source)
            and other.destination.subnet_of(self.destination)
        )

    def matches(self, source, destination, protocol, port):
        return (
            self.protocol in ("any", protocol)
            and self.ports[0] <= port <= self.ports[1]
            and source in self.source
            and destination in self.destination
        )


def findings(rules):
    """Analyse les règles actives et les masquages dus à une seule règle antérieure."""
    results = []
    previous_by_device = {}

    def report(rule, severity, code, message):
        results.append(
            {
                "device": rule["device"],
                "id": rule["id"],
                "severity": severity,
                "code": code,
                "message": message,
            }
        )

    for rule in normalize(rules):
        if not rule["enabled"]:
            continue
        criteria = _Match.from_rule(rule)
        previous = previous_by_device.setdefault(rule["device"], [])
        for earlier, earlier_criteria in previous:
            if not earlier_criteria.covers(criteria):
                continue
            if earlier_criteria == criteria and earlier["action"] == rule["action"]:
                report(
                    rule,
                    "low",
                    "duplicate",
                    f"Les mêmes critères et la même action figurent déjà dans la règle {earlier['id']}.",
                )
            else:
                severity = (
                    "high"
                    if earlier["action"] == "allow" and rule["action"] == "deny"
                    else "medium"
                )
                report(
                    rule,
                    severity,
                    "shadowed",
                    f"La règle antérieure {earlier['id']} couvre tous les flux de cette règle.",
                )
            # Tout flux de cette règle a déjà été couvert. Elle ne peut masquer
            # une règle ultérieure qui ne serait pas déjà couverte par la précédente.
            break
        else:
            previous.append((rule, criteria))
            if rule["action"] == "allow":
                wildcard = ANY6 if criteria.source.version == 6 else ANY_NETWORK
                if criteria.source == criteria.destination == wildcard:
                    severity = (
                        "high"
                        if criteria.protocol == "any" and criteria.ports == ANY_PORTS
                        else "medium"
                    )
                    report(
                        rule,
                        severity,
                        "broad-access",
                        f"Cette autorisation accepte toute source et toute destination IPv{criteria.source.version}.",
                    )
                elif (
                    wildcard in (criteria.source, criteria.destination)
                    and criteria.ports == ANY_PORTS
                ):
                    side = "source" if criteria.source == wildcard else "destination"
                    report(
                        rule,
                        "medium",
                        "broad-access",
                        f"Cette autorisation accepte toute {side} IPv{criteria.source.version} et tous les ports.",
                    )
                if not rule["log"]:
                    report(
                        rule,
                        "low",
                        "logging-disabled",
                        "Les flux autorisés par cette règle ne sont pas journalisés.",
                    )
            if not rule["owner"]:
                report(
                    rule,
                    "low",
                    "owner-missing",
                    "Aucun responsable n’est renseigné pour cette règle.",
                )
    return results


def simulate(rules, device, src, dst, proto, port):
    """Teste un flux IPv4/IPv6 TCP/UDP. La première règle active qui correspond s’applique."""
    device = _label(device, "device")
    index = (
        (rule, _Match.from_rule(rule))
        for rule in normalize(rules)
        if rule["device"] == device and rule["enabled"]
    )
    return simulate_index(index, src, dst, proto, port)


def simulate_index(index, src, dst, proto, port):
    source = _flow_address(src, "src")
    destination = _flow_address(dst, "dst")
    if source.version != destination.version:
        raise ValueError("Familles IPv4/IPv6 différentes.")
    protocol = _choice(proto, ("tcp", "udp"), "proto")
    if isinstance(port, str) and re.fullmatch(r"[0-9]{1,5}", port.strip()):
        port = int(port.strip())
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError(
            "Le port du flux doit être un entier compris entre 1 et 65535."
        )

    for rule, criteria in index:
        if criteria.matches(source, destination, protocol, port):
            return decision_for(rule)
    return {"action": "deny", "id": None}


def _flow_address(value, name):
    value = _label(value, name)
    try:
        if "%" in value:
            raise ValueError
        return ip_address(value)
    except ValueError:
        raise ValueError(
            f"{name} doit être une adresse IPv4/IPv6 individuelle."
        ) from None
