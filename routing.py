# SPDX-License-Identifier: GPL-3.0-only
"""Cartographie et simulation IPv4 hors ligne à partir d'une topologie déclarée."""

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, replace
from ipaddress import IPv4Address

import engine

MAX_DEVICES = 2000
MAX_ROUTES = 2000
MAX_NAT = 1000
MAX_HOPS = 512
NAT_TYPES = ("dnat", "snat")


def _object(value, allowed, required, name):
    if not isinstance(value, dict):
        raise ValueError(f"{name} doit être un objet.")
    if value.keys() - allowed:
        raise ValueError(f"{name} contient un champ inconnu.")
    if required - value.keys():
        raise ValueError(f"{name} contient un champ obligatoire manquant.")


def _rows(value, limit, name):
    if not isinstance(value, list) or len(value) > limit:
        raise ValueError(f"{name} doit être une liste limitée à {limit} entrées.")
    return value


def _flow_port(value, name):
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,5}", value.strip()):
        value = int(value.strip())
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError(f"{name} doit être un entier compris entre 1 et 65535.")
    return value


def _nat_row(row, index):
    name = f"nat[{index}]"
    required = {"id", "device", "type", "translated_ip"}
    _object(
        row,
        required | {"src", "dst", "proto", "port", "translated_port"},
        required,
        name,
    )
    kind = engine._choice(row["type"], NAT_TYPES, f"{name}.type")
    normalized = {
        "id": engine._label(row["id"], f"{name}.id"),
        "device": engine._label(row["device"], f"{name}.device"),
        "type": kind,
        "src": str(engine._network(row.get("src", "any"), f"{name}.src")),
        "dst": str(engine._network(row.get("dst", "any"), f"{name}.dst")),
        "proto": engine._choice(
            row.get("proto", "any"), ("any", "tcp", "udp"), f"{name}.proto"
        ),
        "port": engine._format_ports(engine._ports(row.get("port", "any"))),
        "translated_ip": str(
            engine._flow_address(row["translated_ip"], f"{name}.translated_ip")
        ),
    }
    if "translated_port" in row:
        if kind != "dnat":
            raise ValueError(f"{name}.translated_port est réservé au DNAT.")
        normalized["translated_port"] = _flow_port(
            row["translated_port"], f"{name}.translated_port"
        )
    return normalized


def _normalize(topology, policy):
    _object(topology, {"devices", "routes", "nat"}, set(), "La topologie")
    devices = {
        engine._label(device, "device")
        for device in _rows(topology.get("devices", []), MAX_DEVICES, "devices")
    }
    devices.update(rule["device"] for rule in policy)
    if len(devices) > MAX_DEVICES:
        raise ValueError(
            f"La topologie et la politique peuvent référencer au plus {MAX_DEVICES} équipements."
        )

    routes = []
    seen_routes = set()
    for index, row in enumerate(
        _rows(topology.get("routes", []), MAX_ROUTES, "routes")
    ):
        name = f"routes[{index}]"
        fields = {"device", "prefix", "next_hop"}
        _object(row, fields, fields, name)
        device = engine._label(row["device"], f"{name}.device")
        prefix = str(engine._network(row["prefix"], f"{name}.prefix"))
        next_hop = row["next_hop"]
        if next_hop is not None:
            next_hop = engine._label(next_hop, f"{name}.next_hop")
        if device not in devices or (next_hop is not None and next_hop not in devices):
            raise ValueError(
                f"{name} référence un équipement absent de devices et de la politique."
            )
        key = (device, prefix, next_hop)
        if key not in seen_routes:
            routes.append({"device": device, "prefix": prefix, "next_hop": next_hop})
            seen_routes.add(key)

    nat = []
    seen_nat = set()
    for index, row in enumerate(_rows(topology.get("nat", []), MAX_NAT, "nat")):
        entry = _nat_row(row, index)
        key = (entry["device"], entry["id"])
        if entry["device"] not in devices:
            raise ValueError(
                f"nat[{index}] référence un équipement absent de devices et de la politique."
            )
        if key in seen_nat:
            raise ValueError(
                f"nat[{index}] répète un identifiant NAT sur le même équipement."
            )
        nat.append(entry)
        seen_nat.add(key)
    return {"devices": sorted(devices), "routes": routes, "nat": nat}


def normalize(topology, rules):
    """Valide et copie la topologie, complétée par les équipements de la politique."""
    return _normalize(topology, engine.normalize(rules))


@dataclass(frozen=True)
class _Flow:
    src: IPv4Address
    dst: IPv4Address
    proto: str
    port: int

    def as_json(self):
        return {
            "src": str(self.src),
            "dst": str(self.dst),
            "proto": self.proto,
            "port": self.port,
        }

    def matches(self, criteria):
        return criteria.matches(self.src, self.dst, self.proto, self.port)


@dataclass(frozen=True)
class _Translation:
    row: dict
    match: engine._Match
    address: IPv4Address
    port: int | None

    @classmethod
    def from_row(cls, row):
        return cls(
            row,
            engine._Match.from_rule(row),
            IPv4Address(row["translated_ip"]),
            row.get("translated_port"),
        )

    def apply(self, flow):
        if self.row["type"] == "snat":
            return replace(flow, src=self.address)
        return replace(flow, dst=self.address, port=self.port or flow.port)

    def conflicts_with(self, other):
        """Vérifie si les critères communs permettent deux résultats différents."""
        a, b = self.match, other.match
        first = max(a.ports[0], b.ports[0])
        last = min(a.ports[1], b.ports[1])
        if (
            first > last
            or not a.source.overlaps(b.source)
            or not a.destination.overlaps(b.destination)
            or (a.protocol != b.protocol and "any" not in (a.protocol, b.protocol))
        ):
            return False
        if self.address != other.address:
            return True
        if self.port == other.port:
            return False
        return not (first == last and (self.port or first) == (other.port or first))


def _policy_index(policy):
    result = defaultdict(list)
    for row in policy:
        if row["enabled"]:
            result[row["device"]].append((row, engine._Match.from_rule(row)))
    return result


def _nat_index(nat):
    result = defaultdict(list)
    for row in nat:
        result[row["device"], row["type"]].append(_Translation.from_row(row))
    return result


def _warnings(topology):
    result = []
    next_hops = defaultdict(set)
    for row in topology["routes"]:
        next_hops[row["device"], row["prefix"]].add(row["next_hop"])
    for (device, prefix), hops in next_hops.items():
        if len(hops) > 1:
            result.append(
                {
                    "code": "ambiguous_route",
                    "device": device,
                    "message": f"{prefix} possède plusieurs prochains sauts sur {device}.",
                }
            )
    for (device, kind), entries in _nat_index(topology["nat"]).items():
        conflict_count = 0
        example = None
        for index, entry in enumerate(entries):
            for earlier in entries[:index]:
                if entry.conflicts_with(earlier):
                    conflict_count += 1
                    if example is None:
                        example = (earlier.row["id"], entry.row["id"])
        if conflict_count:
            result.append(
                {
                    "code": "ambiguous_nat",
                    "device": device,
                    "message": f"{conflict_count} paire(s) {kind.upper()} en conflit sur {device}, "
                    f"dont {example[0]} et {example[1]}.",
                }
            )
    return result


def graph(topology, rules):
    """Construit une carte déclarative des routes, règles actives et traductions."""
    policy = engine.normalize(rules)
    topology = _normalize(topology, policy)
    active = [row for row in policy if row["enabled"]]
    counts = Counter(row["device"] for row in active)
    nodes = {
        f"device:{device}": {
            "id": f"device:{device}",
            "label": device,
            "type": "device",
            "rule_count": counts[device],
        }
        for device in topology["devices"]
    }
    edges = []

    def network(value):
        prefix = str(engine._network(value, "network"))
        key = f"network:{prefix}"
        nodes.setdefault(
            key, {"id": key, "label": prefix, "type": "network", "rule_count": 0}
        )
        return key

    for row in topology["routes"]:
        source = f"device:{row['device']}"
        next_hop = row["next_hop"]
        target = network(row["prefix"]) if next_hop is None else f"device:{next_hop}"
        edges.append(
            {
                "source": source,
                "target": target,
                "type": "route",
                "label": row["prefix"],
            }
        )

    for row in active:
        device = f"device:{row['device']}"
        annotation = {
            "type": "policy",
            "label": f"{row['id']} · {row['proto']} {row['port']}",
            "action": row["action"],
            "rule_id": row["id"],
        }
        edges.append(dict(source=network(row["src"]), target=device, **annotation))
        edges.append(dict(source=device, target=network(row["dst"]), **annotation))

    for row in topology["nat"]:
        device = f"device:{row['device']}"
        address = network(row["translated_ip"])
        kind = row["type"]
        criterion = network(row["dst"] if kind == "dnat" else row["src"])
        edges.append(
            {"source": criterion, "target": device, "type": kind, "label": row["id"]}
        )
        edges.append(
            {"source": device, "target": address, "type": kind, "label": row["id"]}
        )

    return {
        "nodes": list(nodes.values()),
        "edges": edges,
        "warnings": _warnings(topology),
    }


def _translate(entries, flow, hop, kind):
    """Applique une traduction, ou signale les traductions incompatibles."""
    candidates = defaultdict(list)
    for entry in entries:
        if flow.matches(entry.match):
            candidates[entry.apply(flow)].append(entry.row["id"])
    if len(candidates) > 1:
        hop["candidates"] = [
            {"type": kind, "ids": ids, "output": output.as_json()}
            for output, ids in candidates.items()
        ]
        return None
    if not candidates:
        return flow
    ((output, ids),) = candidates.items()
    hop["nat"].append(
        {
            "id": ids[0],
            "ids": ids,
            "type": kind,
            "before": flow.as_json(),
            "after": output.as_json(),
        }
    )
    hop["output"] = output.as_json()
    return output


def _matching_routes(entries, destination):
    matched = [
        (prefix.prefixlen, row) for prefix, row in entries if destination in prefix
    ]
    if not matched:
        return []
    longest = max(length for length, _ in matched)
    return [row for length, row in matched if length == longest]


def trace(topology, rules, device, src, dst, proto, port):
    """Suit un flux en appliquant DNAT, filtrage, routage et SNAT à chaque saut."""
    policy = engine.normalize(rules)
    topology = _normalize(topology, policy)
    device = engine._label(device, "device")
    if device not in topology["devices"]:
        raise ValueError("Équipement de départ inconnu.")
    flow = _Flow(
        engine._flow_address(src, "src"),
        engine._flow_address(dst, "dst"),
        engine._choice(proto, ("tcp", "udp"), "proto"),
        _flow_port(port, "port"),
    )

    route_index = defaultdict(list)
    for row in topology["routes"]:
        route_index[row["device"]].append(
            (engine._network(row["prefix"], "prefix"), row)
        )
    policy_index = _policy_index(policy)
    nat_index = _nat_index(topology["nat"])
    seen = set()
    hops = []

    def result(status, message):
        return {
            "status": status,
            "message": message,
            "hops": hops,
            "flow": flow.as_json(),
        }

    for _ in range(MAX_HOPS):
        state = (device, flow)
        if state in seen:
            return result("loop", f"Le même flux revient sur {device}.")
        seen.add(state)
        hop = {
            "device": device,
            "input": flow.as_json(),
            "output": flow.as_json(),
            "policy": None,
            "route": None,
            "nat": [],
        }
        hops.append(hop)

        translated = _translate(nat_index[device, "dnat"], flow, hop, "dnat")
        if translated is None:
            return result(
                "ambiguous_nat",
                f"Plusieurs traductions DNAT correspondent sur {device}.",
            )
        flow = translated
        decision = next(
            (row for row, criteria in policy_index[device] if flow.matches(criteria)),
            None,
        )
        if decision is None:
            hop["policy"] = {"action": "deny", "id": None}
            return result(
                "denied", f"Le filtrage par défaut refuse le flux sur {device}."
            )
        hop["policy"] = {"action": decision["action"], "id": decision["id"]}
        if decision["action"] == "deny":
            return result(
                "denied", f"La règle {decision['id']} refuse le flux sur {device}."
            )

        routes = _matching_routes(route_index[device], flow.dst)
        if not routes:
            return result(
                "no_route", f"Aucune route déclarée vers {flow.dst} sur {device}."
            )
        if len(routes) > 1:
            hop["candidates"] = routes
            return result(
                "ambiguous_route",
                f"Plusieurs prochains sauts correspondent sur {device}.",
            )
        (route,) = routes
        hop["route"] = route

        translated = _translate(nat_index[device, "snat"], flow, hop, "snat")
        if translated is None:
            return result(
                "ambiguous_nat",
                f"Plusieurs traductions SNAT correspondent sur {device}.",
            )
        flow = translated
        if route["next_hop"] is None:
            return result(
                "delivered",
                f"Le réseau déclaré directement connecté est atteint sur {device}.",
            )
        device = route["next_hop"]

    return result(
        "hop_limit", f"La simulation a atteint la limite de {MAX_HOPS} sauts."
    )
