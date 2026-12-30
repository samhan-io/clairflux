# SPDX-License-Identifier: GPL-3.0-only
"""Cartographie et simulation IPv4/IPv6 hors ligne à partir d'une topologie déclarée."""

import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, replace
from datetime import datetime
from ipaddress import IPv4Address, IPv6Address, ip_address
from pathlib import Path
from time import monotonic

import contexts
import engine

TARGETS = {
    row["id"]: row
    for row in json.loads(
        (Path(__file__).parent / "static" / "targets.json").read_text(encoding="utf-8")
    )
}

MAX_DEVICES = 2000
MAX_ROUTES = 2000
MAX_NAT = 1000
MAX_HOPS = 512
NAT_TYPES = ("dnat", "snat", "cgnat")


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
        required
        | {"src", "dst", "proto", "port", "translated_port", "src_port", "origin"},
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
    normalized.update(engine.origin_fields(row))
    family = ip_address(normalized["translated_ip"]).version
    for side in ("src", "dst"):
        if family == 6 and row.get(side, "any") == "any":
            normalized[side] = "::/0"
        if engine._network(normalized[side], side).version != family:
            raise ValueError("Changement de famille NAT non pris en charge.")
    if "src_port" in row:
        normalized["src_port"] = _flow_port(row["src_port"], "src_port")
    if kind == "cgnat" and (
        family != 4
        or "src_port" not in row
        or "translated_port" not in row
        or normalized["proto"] == "any"
        or engine._network(normalized["src"], "src").prefixlen != 32
    ):
        raise ValueError(
            "CGNAT : liaison IPv4 individuelle, protocole et ports source obligatoires."
        )
    if "translated_port" in row:
        normalized["translated_port"] = _flow_port(
            row["translated_port"], f"{name}.translated_port"
        )
    return normalized


def _profiles(raw, devices, policy):
    """Le type est descriptif. Le traitement dépend des fonctions déclarées."""
    if not isinstance(raw, dict) or raw.keys() - devices:
        raise ValueError("Équipement de profil inconnu.")
    profiles = {}
    for device, node in raw.items():
        _object(
            node,
            {
                "kind",
                "filter",
                "label",
                "technology",
                "version",
                "model",
                "pipeline",
                *contexts.PROFILE_FIELDS,
            },
            {"kind"},
            "profile",
        )
        kind = engine._choice(
            node["kind"],
            (
                "firewall",
                "router",
                "switch_l3",
                "bigip",
                "load_balancer",
                "gateway",
                "other",
                "unknown",
            ),
            "kind",
        )
        mode = engine._choice(
            node.get("filter", "rules" if kind == "firewall" else "unknown"),
            ("rules", "none", "unknown"),
            "filter",
        )
        if mode == "none" and any(r["device"] == device for r in policy):
            raise ValueError(
                "Des règles existent sur un équipement déclaré sans filtrage."
            )
        profiles[device] = {"kind": kind, "filter": mode}
        profiles[device].update(contexts.profile(node, kind, mode))
        if "pipeline" in node:
            if (
                node["pipeline"] != "fortigate_central_nat"
                or kind != "firewall"
                or node.get("technology") != "fortinet-fortigate"
                or mode != "rules"
            ):
                raise ValueError(
                    "Central NAT exige un profil FortiGate avec filtrage par règles."
                )
            profiles[device]["pipeline"] = node["pipeline"]
        if "technology" in node:
            key = engine._label(node["technology"], "technology")
            if key not in TARGETS:
                raise ValueError("Technologie inconnue.")
            profiles[device]["technology"] = key
        for attribute in ("model", "version"):
            if attribute in node:
                profiles[device][attribute] = engine._label(node[attribute], attribute)
        if "label" in node:
            profiles[device]["label"] = engine._label(node["label"], "label")
    return profiles


def _virtuals(entries, profiles):
    domains = contexts.domain_index(profiles)
    result = []
    seen = set()
    for item in _rows(entries, 256, "virtuals"):
        keys = {"device", "id", "vip", "proto", "port", "pool", "members"}
        _object(item, keys | {"snat"}, keys, "virtual")
        device = engine._label(item["device"], "device")
        if profiles.get(device, {}).get("kind") not in ("bigip", "load_balancer"):
            raise ValueError("Profil de répartiteur requis pour un VIP.")
        vip = engine._flow_address(item["vip"], "vip")
        protocol = engine._choice(item["proto"], ("tcp", "udp"), "proto")
        port = _flow_port(item["port"], "port")
        translation = {}
        if "snat" in item:
            snat = item["snat"]
            if snat != "automap":
                pool = [
                    engine._flow_address(a, "snat") for a in _rows(snat, 128, "snat")
                ]
                if not pool or any(a.version != vip.version for a in pool):
                    raise ValueError("Pool SNAT invalide.")
                snat = sorted({str(a) for a in pool})
            translation["snat"] = snat
        key = (device, str(vip), protocol, port)
        if key in seen:
            raise ValueError("VIP ambigu.")
        seen.add(key)
        members = []
        for m in _rows(item["members"], 128, "members"):
            _object(
                m,
                {"ip", "port", "state", "route_domain"},
                {"ip", "port", "state"},
                "member",
            )
            address = engine._flow_address(m["ip"], "ip")
            if address.version != vip.version:
                raise ValueError("VIP et membre de familles différentes.")
            domain = {}
            if "route_domain" in m:
                number = contexts.domain_id(m["route_domain"])
                contexts.domain_device(profiles, device, number, domains)
                domain["route_domain"] = number
            members.append(
                {
                    **domain,
                    "ip": str(address),
                    "port": _flow_port(m["port"], "port"),
                    "state": engine._choice(
                        m["state"], ("up", "down", "unknown"), "state"
                    ),
                }
            )
        result.append(
            {
                "device": device,
                "id": engine._label(item["id"], "id"),
                "pool": engine._label(item["pool"], "pool"),
                "vip": str(vip),
                "proto": protocol,
                "port": port,
                "members": members,
                **translation,
            }
        )
    return result


def _normalize(topology, policy):
    _object(
        topology,
        {"devices", "routes", "nat", "profiles", "virtuals"},
        set(),
        "La topologie",
    )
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
    seen_routes = {}
    for index, row in enumerate(
        _rows(topology.get("routes", []), MAX_ROUTES, "routes")
    ):
        name = f"routes[{index}]"
        fields = {"device", "prefix", "next_hop"}
        _object(
            row,
            fields | {"protocol", "observed_at", *contexts.LINK_FIELDS},
            fields,
            name,
        )
        device = engine._label(row["device"], f"{name}.device")
        prefix = str(engine._network(row["prefix"], f"{name}.prefix"))
        next_hop = row["next_hop"]
        if next_hop is not None:
            next_hop = engine._label(next_hop, f"{name}.next_hop")
        if device not in devices or (next_hop is not None and next_hop not in devices):
            raise ValueError(
                f"{name} référence un équipement absent de devices et de la politique."
            )
        info = {
            key: engine._label(row[key], key)
            for key in contexts.LINK_FIELDS
            if key in row
        }
        link_signature = (tuple(info.items()), row.get("protocol") == "vdom_transit")
        if "protocol" in row:
            protocol = engine._choice(
                row["protocol"],
                ("connected", "static", "bgp", "ospf", "isis", "vdom_transit"),
                "protocol",
            )
            info["protocol"] = protocol
            if (protocol == "connected") != (next_hop is None):
                raise ValueError("Un réseau connecté seul admet un prochain saut nul.")
            if protocol in ("bgp", "ospf", "isis") and "observed_at" not in row:
                raise ValueError("Horodatage requis pour une route apprise.")
        if "observed_at" in row:
            stamp = datetime.fromisoformat(
                engine._label(row["observed_at"], "observed_at")
            )
            if stamp.tzinfo is None:
                raise ValueError("Fuseau horaire obligatoire.")
            info["observed_at"] = stamp.isoformat()
        key = (device, prefix, next_hop)
        if key not in seen_routes:
            routes.append(
                {"device": device, "prefix": prefix, "next_hop": next_hop, **info}
            )
            seen_routes[key] = link_signature
        elif seen_routes[key] != link_signature:
            raise ValueError("Liens différents pour une même route.")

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
    profiles = _profiles(topology.get("profiles", {}), devices, policy)
    contexts.validate(profiles, routes)
    virtuals = _virtuals(topology.get("virtuals", []), profiles)
    if any(
        n["type"] == "dnat"
        and profiles.get(n["device"], {}).get("kind") in ("bigip", "load_balancer")
        for n in nat
    ):
        raise ValueError("Utilisez les VIP pour le DNAT du répartiteur.")
    translated_devices = {v["device"] for v in virtuals if "snat" in v}
    if any(n["device"] in translated_devices for n in nat):
        raise ValueError("SNAT du répartiteur et règles NAT locales incompatibles.")
    return {
        "devices": sorted(devices),
        "routes": routes,
        "nat": nat,
        "profiles": profiles,
        "virtuals": virtuals,
    }


def normalize(topology, rules):
    """Valide et copie la topologie, complétée par les équipements de la politique."""
    return _normalize(topology, engine.normalize(rules))


@dataclass(frozen=True)
class _Flow:
    src: IPv4Address | IPv6Address
    dst: IPv4Address | IPv6Address
    proto: str
    port: int
    src_port: int | None = None

    def as_json(self):
        return {
            "src": str(self.src),
            "dst": str(self.dst),
            "proto": self.proto,
            "port": self.port,
            "src_port": self.src_port,
        }

    def matches(self, criteria):
        return criteria.matches(self.src, self.dst, self.proto, self.port)


@dataclass(frozen=True)
class _Translation:
    row: dict
    match: engine._Match
    address: IPv4Address | IPv6Address
    port: int | None

    @classmethod
    def from_row(cls, row):
        return cls(
            row,
            engine._Match.from_rule(row),
            ip_address(row["translated_ip"]),
            row.get("translated_port"),
        )

    def apply(self, flow):
        if self.row["type"] in ("snat", "cgnat"):
            return replace(flow, src=self.address, src_port=self.port or flow.src_port)
        return replace(flow, dst=self.address, port=self.port or flow.port)

    def conflicts_with(self, other):
        """Vérifie si les critères communs permettent deux résultats différents."""
        a, b = self.match, other.match
        first = max(a.ports[0], b.ports[0])
        last = min(a.ports[1], b.ports[1])
        if (
            a.source.version != b.source.version
            or (
                self.row.get("src_port")
                and other.row.get("src_port")
                and self.row["src_port"] != other.row["src_port"]
            )
            or first > last
            or not a.source.overlaps(b.source)
            or not a.destination.overlaps(b.destination)
            or (a.protocol != b.protocol and "any" not in (a.protocol, b.protocol))
        ):
            return False
        if self.address != other.address:
            return True
        if self.port == other.port:
            return False
        if self.row["type"] != "dnat":
            return True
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
        result[row["device"], "dnat" if row["type"] == "dnat" else "snat"].append(
            _Translation.from_row(row)
        )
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
            "kind": topology["profiles"].get(device, {}).get("kind", "firewall"),
            "rule_count": counts[device],
            **{
                k: v
                for k, v in topology["profiles"].get(device, {}).items()
                if k in contexts.PROFILE_FIELDS
            },
        }
        for device in topology["devices"]
    }
    edges = []

    profiles = topology["profiles"]

    def network(value, device):
        prefix = str(engine._network(value, "network"))
        # Des contextes isolés peuvent réutiliser exactement le même préfixe.
        key = f"network:{prefix}"
        if "chassis" in profiles.get(device, {}):
            key = f"network:context:{len(device)}:{device}:{prefix}"
        nodes.setdefault(
            key, {"id": key, "label": prefix, "type": "network", "rule_count": 0}
        )
        return key

    for row in topology["routes"]:
        source = f"device:{row['device']}"
        next_hop = row["next_hop"]
        target = (
            network(row["prefix"], row["device"])
            if next_hop is None
            else f"device:{next_hop}"
        )
        metadata = {k: row[k] for k in contexts.LINK_FIELDS if k in row}
        if "context_link" in row:
            link = contexts.transition(profiles, row["device"], next_hop, "route", row)
            metadata.update(reason="route", blocked=link.get("blocked", False))
        edges.append(
            {
                "source": source,
                "target": target,
                "type": "route",
                "label": row["prefix"],
                **metadata,
            }
        )

    domains = contexts.domain_index(profiles)
    implicit = set()

    def context_edge(device, peer, reason):
        key = (device, peer, reason)
        if key in implicit or peer == device:
            return
        implicit.add(key)
        link = contexts.transition(profiles, device, peer, reason)
        edges.append(
            {
                "source": "device:" + device,
                "target": "device:" + peer,
                "type": "route",
                "label": "Parent" if reason == "parent" else "Membre",
                "reason": reason,
                "context_link": f"{link['from']} → {link['to']}",
                "blocked": link.get("blocked", False),
            }
        )

    for name, profile in profiles.items():
        if "parent" in profile:
            context_edge(name, profile["parent"], "parent")

    for row in active:
        device = f"device:{row['device']}"
        annotation = {
            "type": "policy",
            "label": f"{row['id']} · {row['proto']} {row['port']}",
            "action": row["action"],
            "rule_id": row["id"],
        }
        edges.append(
            dict(source=network(row["src"], row["device"]), target=device, **annotation)
        )
        edges.append(
            dict(source=device, target=network(row["dst"], row["device"]), **annotation)
        )

    for v in topology["virtuals"]:
        device = "device:" + v["device"]
        edges.append(
            {
                "source": network(v["vip"], v["device"]),
                "target": device,
                "type": "vip",
                "label": v["id"],
            }
        )
        for m in v["members"]:
            peer = v["device"]
            if "route_domain" in m:
                peer = contexts.domain_device(
                    profiles, peer, m["route_domain"], domains
                )
                context_edge(v["device"], peer, "member")
            edges.append(
                {
                    "source": device,
                    "target": network(m["ip"], peer),
                    "type": "pool",
                    "label": v["pool"] + " · " + m["state"],
                }
            )
    for row in topology["nat"]:
        device = f"device:{row['device']}"
        address = network(row["translated_ip"], row["device"])
        kind = row["type"]
        criterion = network(row["dst"] if kind == "dnat" else row["src"], row["device"])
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
    unknown = False
    matched_type = kind
    for entry in entries:
        if flow.matches(entry.match):
            expected = entry.row.get("src_port")
            if expected and flow.src_port != expected:
                if flow.src_port is None or entry.row["type"] == "cgnat":
                    unknown = True
                continue
            if entry.row["type"] == "cgnat":
                matched_type = "cgnat"
            candidates[entry.apply(flow)].append(entry.row["id"])
    if unknown and (not candidates or flow.src_port is None or matched_type != "cgnat"):
        hop["missing_binding"] = True
        return None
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
            "origins": {
                e.row["id"]: e.row["origin"]
                for e in entries
                if e.row["id"] in ids and "origin" in e.row
            },
            "type": matched_type,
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


def compile_policy(topology, rules):
    """Valider les données une fois par version et indexer les critères ordonnés."""
    policy = engine.normalize(rules)
    topology = _normalize(topology, policy)
    route_index = defaultdict(list)
    for row in topology["routes"]:
        route_index[row["device"]].append(
            (engine._network(row["prefix"], "prefix"), row)
        )
    policy_index = _policy_index(policy)
    nat_index = _nat_index(topology["nat"])
    return topology, dict(route_index), dict(policy_index), dict(nat_index)


def trace(topology, rules, device, src, dst, proto, port, src_port=None):
    return trace_compiled(
        compile_policy(topology, rules), device, src, dst, proto, port, src_port
    )


MAX_PATHS = 32
MAX_PATH_STEPS = 2048
MAX_PATH_BYTES = 4 * 1024 * 1024
MAX_PATH_SECONDS = 2.0


class _BudgetReached(Exception):
    """Le dernier parcours incomplet doit être écarté."""


class _Branches:
    """Rejouer les décisions en profondeur sans matérialiser le produit cartésien.

    Un seul vecteur de choix et la position du dernier embranchement encore
    ouvert suffisent. Le flux, les traductions et les boucles restent propres
    à chaque chemin. L'ordre des déclarations départage les alternatives.
    """

    def __init__(self):
        self.decisions = []
        self.depth = 0
        self.pending = None
        self.steps = 0
        self.deadline = monotonic() + MAX_PATH_SECONDS

    def choose(self, candidates):
        if self.depth == len(self.decisions):
            self.decisions.append(0)
        index = self.decisions[self.depth]
        if index + 1 < len(candidates):
            self.pending = self.depth
        self.depth += 1
        return candidates[index]

    def advance(self):
        self.decisions[self.pending] += 1
        del self.decisions[self.pending + 1 :]
        self.pending = None
        self.depth = 0

    def step(self):
        if self.steps >= MAX_PATH_STEPS or monotonic() >= self.deadline:
            raise _BudgetReached
        self.steps += 1


def trace_paths(
    topology,
    rules,
    device,
    src,
    dst,
    proto,
    port,
    src_port=None,
    *,
    max_paths=MAX_PATHS,
):
    """Énumérer les chemins possibles selon les instantanés fournis."""
    return trace_paths_compiled(
        compile_policy(topology, rules),
        device,
        src,
        dst,
        proto,
        port,
        src_port,
        max_paths=max_paths,
    )


def trace_paths_compiled(
    compiled, device, src, dst, proto, port, src_port=None, *, max_paths=MAX_PATHS
):
    """Un résultat complet exige une décision connue sur chaque branche.

    Les meilleurs préfixes ex æquo représentent des hypothèses de routage.
    Aucune sélection de session, pondération de pool ou fonction de hachage
    n'est inférée. Une inconnue reste visible même si d'autres chemins passent.
    """
    if type(max_paths) is not int or not 1 <= max_paths <= MAX_PATHS:
        raise ValueError(f"max_paths doit être un entier de 1 à {MAX_PATHS}.")
    cursor = _Branches()
    paths = []
    size = 0
    truncated = True
    while len(paths) < max_paths:
        try:
            path = _trace(compiled, device, src, dst, proto, port, src_port, cursor)
        except _BudgetReached:
            break
        size += len(
            json.dumps(path, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        )
        if size > MAX_PATH_BYTES and paths:
            break
        paths.append(path)
        if cursor.pending is None:
            truncated = False
            break
        cursor.advance()
    definite = {"delivered", "denied", "no_route", "no_member", "loop"}
    return {
        "paths": paths,
        "truncated": truncated,
        "complete": not truncated and all(p["status"] in definite for p in paths),
    }


def trace_compiled(compiled, device, src, dst, proto, port, src_port=None):
    """Le mode simple s’arrête à la première ambiguïté."""
    return _trace(compiled, device, src, dst, proto, port, src_port, None)


def _trace(compiled, device, src, dst, proto, port, src_port, cursor):
    """Chaque simulation conserve ses seuls états de flux, sans modifier les index."""
    topology, route_index, policy_index, nat_index = compiled
    flow = _Flow(
        engine._flow_address(src, "src"),
        engine._flow_address(dst, "dst"),
        engine._choice(proto, ("tcp", "udp"), "proto"),
        _flow_port(port, "port"),
        _flow_port(src_port, "src_port") if src_port not in ("", None) else None,
    )
    if flow.src.version != flow.dst.version:
        raise ValueError("Familles IPv4/IPv6 différentes.")
    if device in ("", None):
        direct = [
            (engine._network(r["prefix"], "prefix"), r)
            for r in topology["routes"]
            if r["next_hop"] is None and not r["prefix"].endswith("/0")
        ]
        choices = _matching_routes(direct, flow.src)
        if cursor and len(choices) > 1:
            choices = [cursor.choose(choices)]
        if len(choices) != 1:
            return {
                "status": "ambiguous_source" if choices else "unknown_source",
                "hops": [],
                "flow": flow.as_json(),
                "message": "Sélectionnez le départ. Aucun réseau connecté unique pour ce poste.",
                "candidates": choices,
            }
        device = choices[0]["device"]
    device = engine._label(device, "device")
    if device not in topology["devices"]:
        raise ValueError("Équipement de départ inconnu.")

    seen = set()
    hops = []

    def result(status, message):
        return {
            "status": status,
            "message": message,
            "hops": hops,
            "flow": flow.as_json(),
        }

    def lookup_route():
        # Utilise le flux courant après traduction de destination ou sélection du membre.
        hop["steps"].append("route")
        routes = _matching_routes(route_index.get(device, ()), flow.dst)
        if not routes:
            if "parent" in profile:
                return None
            return result(
                "no_route", f"Aucune route déclarée vers {flow.dst} sur {device}."
            )
        if cursor and len(routes) > 1:
            routes = [cursor.choose(routes)]
        if len(routes) > 1:
            hop["candidates"] = routes
            return result(
                "ambiguous_route",
                f"Plusieurs prochains sauts correspondent sur {device}.",
            )
        (route,) = routes
        hop["route"] = route
        if route.get("protocol") == "vdom_transit":
            return result(
                "unknown_transit",
                "La cible appartient au lien inter-VDOM. Livraison non vérifiable.",
            )

        return None

    profiles = topology["profiles"]
    internal_rd = False
    for _ in range(MAX_HOPS):
        if cursor:
            cursor.step()
        state = (device, flow, internal_rd)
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
            "steps": [],
        }
        profile = topology["profiles"].get(
            device, {"kind": "firewall", "filter": "rules"}
        )
        hop["profile"] = profile
        hops.append(hop)
        if profile["filter"] == "unknown":
            return result(
                "unknown_filter",
                f"Filtrage non renseigné sur {device}. Précisez le profil de cet équipement.",
            )

        hop["steps"].append("dnat")
        translated = _translate(nat_index.get((device, "dnat"), ()), flow, hop, "dnat")
        if translated is None:
            if hop.get("missing_binding"):
                return result(
                    "unknown_binding",
                    "Port source ou correspondance NAT manquante sur " + device,
                )
            return result(
                "ambiguous_nat",
                f"Plusieurs traductions DNAT correspondent sur {device}.",
            )
        flow = translated
        central = profile.get("pipeline") == "fortigate_central_nat"
        if central:
            failure = lookup_route()
            if failure:
                return failure
        if profile["filter"] == "rules":
            hop["steps"].append("policy")
            decision = next(
                (
                    row
                    for row, criteria in policy_index.get(device, ())
                    if flow.matches(criteria)
                ),
                None,
            )
            if decision is None:
                hop["policy"] = {"action": "deny", "id": None}
                return result(
                    "denied", f"Le filtrage par défaut refuse le flux sur {device}."
                )
            hop["policy"] = engine.decision_for(decision)
            if decision["action"] == "deny":
                return result(
                    "denied", f"La règle {decision['id']} refuse le flux sur {device}."
                )

        vip = None
        peer = None
        # Un transfert de table au sein du BIG-IP ne crée pas une nouvelle
        # connexion cliente et ne doit pas sélectionner un second VIP.
        if profile["kind"] in ("bigip", "load_balancer") and not internal_rd:
            hop["steps"].append("vip")
            vip = next(
                (
                    v
                    for v in topology["virtuals"]
                    if v["device"] == device
                    and v["vip"] == str(flow.dst)
                    and v["port"] == flow.port
                    and v["proto"] == flow.proto
                ),
                None,
            )
            if not vip:
                return result(
                    "unknown_vip", f"Aucun VIP correspondant déclaré sur {device}."
                )
            hop["virtual"] = {"id": vip["id"], "vip": vip["vip"], "pool": vip["pool"]}
            members = [m for m in vip["members"] if m["state"] != "down"]
            if not members:
                return result("no_member", "Aucun membre disponible déclaré.")
            if cursor and len(members) > 1:
                members = [cursor.choose(members)]
            if len(members) != 1 or members[0]["state"] != "up":
                hop["candidates"] = members
                return result(
                    "unknown_member",
                    "Membre du pool indéterminé. Consultez les candidats.",
                )
            member = members[0]
            flow = replace(
                flow, dst=ip_address(member["ip"]), port=member["port"], src_port=None
            )
            hop["virtual"]["member"] = member
            hop["output"] = flow.as_json()

            if (
                "route_domain" in member
                and member["route_domain"] != profile["route_domain"]
            ):
                peer = contexts.domain_device(profiles, device, member["route_domain"])

        if not central and peer is None:
            failure = lookup_route()
            if failure:
                return failure
        route = hop["route"]
        if peer is not None:
            reason = "member"
        elif route is None:
            # Aucun préfixe local. Le parent déclaré a sa propre table de routage.
            reason, peer = "parent", profile["parent"]
        else:
            reason, peer = "route", route["next_hop"]
        link = None
        if reason != "route" or "context_link" in route:
            link = contexts.transition(profiles, device, peer, reason, route)
            link["next_hop"] = peer
            if link.get("blocked"):
                hop["context_link"] = link
                hop["steps"].append("context_link")
                return result(
                    "denied",
                    f"Isolation stricte entre {link['from']} et {link['to']} sur {profile['chassis']}.",
                )

        hop["steps"].append("snat")
        # Une adresse automap dépend notamment de l’interface de sortie.
        if vip and "snat" in vip:
            pool = vip["snat"]
            if pool == "automap" or len(pool) != 1:
                hop["candidates"] = pool
                return result(
                    "unknown_binding", "Adresse SNAT du répartiteur indéterminée."
                )
            before = flow.as_json()
            flow = replace(flow, src=ip_address(pool[0]), src_port=None)
            hop["output"] = flow.as_json()
            hop["nat"].append(
                {
                    "id": vip["id"],
                    "type": "snat",
                    "before": before,
                    "after": flow.as_json(),
                }
            )
        translated = _translate(nat_index.get((device, "snat"), ()), flow, hop, "snat")
        if translated is None:
            if hop.get("missing_binding"):
                return result(
                    "unknown_binding",
                    "Port source ou correspondance NAT manquante sur " + device,
                )
            return result(
                "ambiguous_nat",
                f"Plusieurs traductions SNAT correspondent sur {device}.",
            )
        flow = translated
        if peer is None:
            return result(
                "delivered",
                f"Le réseau déclaré directement connecté est atteint sur {device}.",
            )
        internal_rd = bool(link and link["type"] == "route_domain")
        if link:
            hop["context_link"] = link
            hop["steps"].append("context_link")
        elif "vdom_link" in route:
            hop["steps"].append("vdom_link")
            hop["peer_vdom"] = profiles[peer]["vdom"]
        device = peer

    return result(
        "hop_limit", f"La simulation a atteint la limite de {MAX_HOPS} sauts."
    )
