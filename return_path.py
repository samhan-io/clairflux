# SPDX-License-Identifier: GPL-3.0-only
"""Comparer deux suites de tables L3, sans déduire une session ni un filtrage.

Seules les translations effectivement choisies à l'aller sont inversables.
Une branche retour indéterminée ne constitue pas une preuve d'asymétrie.
"""

import json
from ipaddress import ip_address
from time import monotonic

import contexts
import engine
import routing

# Ces plafonds s'appliquent à chacun des 32 chemins aller au maximum.
MAX_HOPS = 128
MAX_ROUTE_ROWS = 8192
MAX_CANDIDATES = 32


def _reverse(flow):
    return {
        "src": flow["dst"],
        "dst": flow["src"],
        "src_port": flow["port"],
        "port": flow["src_port"],
        "proto": flow["proto"],
    }


def _undo(hop, translation):
    """Retrouver le tuple précédant la translation sans allouer de port."""
    original = translation["type"]
    before = hop["output"]
    if before != _reverse(translation["after"]):
        return False
    after = _reverse(translation["before"])
    if (
        original in ("snat", "cgnat")
        and after["port"] is None
        and before["port"] is not None
    ):
        return False
    kind = "snat" if original == "dnat" else "dnat"
    hop["steps"].append(kind)
    hop["nat"].append(
        {
            **translation,
            "type": kind,
            "inverse_of": original,
            "before": before,
            "after": after,
        }
    )
    hop["output"] = after
    return True


MAX_PATHS = 32
MAX_TOTAL_PATHS = 128
MAX_TOTAL_STEPS = 4096
MAX_TOTAL_BYTES = 4 * 1024 * 1024
MAX_SECONDS = 2.0


class Budget:
    """Budget d'une seule requête, partagé par tous les chemins aller."""

    def __init__(self):
        self.paths = 0
        self.steps = 0
        self.size = 0
        self.deadline = None

    def check(self):
        now = monotonic()
        if self.deadline is None:
            self.deadline = now + MAX_SECONDS
        if (
            now >= self.deadline
            or self.paths >= MAX_TOTAL_PATHS
            or self.size >= MAX_TOTAL_BYTES
        ):
            raise routing._BudgetReached

    def step(self):
        self.check()
        if self.steps >= MAX_TOTAL_STEPS:
            raise routing._BudgetReached
        self.steps += 1

    def include(self, analysis):
        size = len(
            json.dumps(analysis, ensure_ascii=False, separators=(",", ":")).encode(
                "utf-8"
            )
        )
        self.check()
        if self.size + size > MAX_TOTAL_BYTES:
            raise routing._BudgetReached
        self.size += size
        self.paths += 1


def analyze_paths(compiled, forward, *, start=None, budget=None):
    """Développer les meilleurs préfixes ex æquo à chaque saut retour.

    Le curseur de l'aller fournit uniquement l'ordre des choix en profondeur.
    Le budget retour est indépendant et inclut les préfixes rejoués. Chaque
    branche repart avec ses propres liaisons NAT et son détecteur de boucle.
    """
    if budget is None:
        budget = Budget()
    cursor = routing._Branches()
    paths = []
    truncated = False
    while True:
        try:
            budget.check()
            analysis = _analyze(compiled, forward, start, cursor, budget)
            budget.include(analysis)
        except routing._BudgetReached:
            truncated = True
            break
        paths.append(analysis)
        if analysis["path"] and analysis["path"]["status"] == "hop_limit":
            truncated = True
        if cursor.pending is None:
            break
        if len(paths) >= MAX_PATHS:
            truncated = True
            break
        cursor.advance()
    return {
        "paths": paths,
        "complete": not truncated and all(a["verdict"] != "unknown" for a in paths),
        "truncated": truncated,
    }


def analyze(compiled, forward, *, start=None):
    """Conserver le diagnostic simple, arrêté au premier choix de routes."""
    return _analyze(compiled, forward, start, None, None)


def _analyze(compiled, forward, start, cursor, shared):
    """Suivre le meilleur préfixe vers le client, indépendamment du chemin attendu."""
    topology, route_index, _, _ = compiled
    profiles = topology["profiles"]
    if start not in (None, ""):
        start = engine._label(start, "start")
        if start not in topology["devices"]:
            raise ValueError("Équipement de départ du retour inconnu.")
    initial = forward["hops"]
    expected = [h["device"] for h in reversed(initial)]
    observed = []
    hops = []

    def finish(status, message):
        delivered = status == "delivered"
        divergence = next(
            (
                i
                for i, d in enumerate(observed)
                if i >= len(expected) or d != expected[i]
            ),
            None,
        )
        if delivered and divergence is None and len(observed) < len(expected):
            divergence = len(observed)
        verdict = "unknown"
        if delivered:
            verdict = "symmetric" if divergence is None else "asymmetric"
        path = None
        if hops:
            path = {
                "status": status,
                "message": message,
                "flow": hops[-1]["output"],
                "hops": hops,
            }
        return {
            "verdict": verdict,
            "message": message,
            "expected": expected,
            "observed": observed,
            "divergence": divergence,
            "path": path,
        }

    if forward["status"] != "delivered" or not initial:
        return finish(
            "unknown_return", "Un aller livré est nécessaire pour étudier le retour."
        )
    if any(h.get("virtual") for h in initial):
        return finish(
            "unknown_return",
            "La connexion côté serveur du répartiteur ne permet pas de déduire le retour côté client.",
        )
    # Une liaison ne s'applique que sur son équipement et dans l'ordre inverse.
    # Un détour par un routeur tiers est possible entre deux translations.
    pending = [h for h in initial if h["nat"]]
    device = start or expected[0]
    flow = _reverse(forward["flow"])
    seen = set()
    budget = MAX_ROUTE_ROWS
    for _ in range(MAX_HOPS):
        if shared is not None:
            shared.step()
        state = (device, flow["src"], flow["dst"], flow["src_port"], flow["port"])
        if state in seen:
            return finish("loop", f"Boucle de routage retour sur {device}.")
        seen.add(state)
        profile = profiles.get(device, {"kind": "firewall", "filter": "rules"})
        hop = {
            "device": device,
            "profile": profile,
            "input": flow,
            "output": flow,
            "steps": [],
            "nat": [],
            "policy": None,
            "route": None,
        }
        observed.append(device)
        hops.append(hop)
        if (
            profile["kind"] in ("bigip", "load_balancer")
            and "route_domain" not in profile
        ):
            return finish(
                "unknown_vip", f"Traitement du répartiteur indéterminé sur {device}."
            )

        translations = []
        if (
            pending
            and pending[-1]["device"] == device
            and _reverse(pending[-1]["output"]) == flow
        ):
            translations = pending.pop()["nat"]
        elif any(h["device"] == device for h in pending):
            return finish(
                "unknown_binding", f"Correspondance NAT retour incertaine sur {device}."
            )
        for t in reversed(translations):
            if t["type"] in ("snat", "cgnat") and not _undo(hop, t):
                return finish(
                    "unknown_binding",
                    f"Adresse ou port de retour inconnu sur {device}.",
                )

        entries = route_index.get(device, ())
        budget -= len(entries)
        if budget < 0:
            return finish("hop_limit", "Budget de recherche des routes retour épuisé.")
        hop["steps"].append("route")
        matches = routing._matching_routes(entries, ip_address(hop["output"]["dst"]))
        if cursor is not None and len(matches) > 1:
            matches = [cursor.choose(matches)]
        if len(matches) > 1:
            hop["candidates"] = matches[:MAX_CANDIDATES]
            hop["candidate_count"] = len(matches)
            return finish(
                "ambiguous_route",
                f"Plusieurs routes retour de même priorité sur {device}.",
            )
        if matches:
            route = hop["route"] = matches[0]
            if route.get("protocol") == "vdom_transit":
                return finish(
                    "unknown_transit",
                    "Destination retour sur le lien de transit inter-VDOM.",
                )
            peer = route["next_hop"]
        elif "parent" in profile:
            route = None
            peer = profile["parent"]
        else:
            return finish("no_route", f"Aucune route retour déclarée sur {device}.")

        link = None
        if route is None or "context_link" in route:
            reason = "parent" if route is None else "route"
            link = contexts.transition(profiles, device, peer, reason, route)
            link["next_hop"] = peer
            if link.get("blocked"):
                hop["context_link"] = link
                hop["steps"].append("context_link")
                return finish(
                    "denied", f"Isolation stricte au retour entre {device} et {peer}."
                )

        for t in reversed(translations):
            if t["type"] == "dnat" and not _undo(hop, t):
                return finish(
                    "unknown_binding",
                    f"Translation de source retour incertaine sur {device}.",
                )
        flow = hop["output"]
        if peer is None:
            if pending or flow != _reverse(initial[0]["input"]):
                return finish(
                    "unknown_binding",
                    "Le chemin retour ne restitue pas toutes les translations de l’aller.",
                )
            if observed == expected:
                return finish(
                    "delivered",
                    "Le retour traverse les mêmes équipements dans l’ordre inverse.",
                )
            return finish(
                "delivered", "Le routage retour diffère du parcours aller inversé."
            )
        if link:
            hop["context_link"] = link
            hop["steps"].append("context_link")
        elif "vdom_link" in route:
            hop["peer_vdom"] = profiles[peer]["vdom"]
            hop["steps"].append("vdom_link")
        device = peer
    return finish("hop_limit", "Limite de sauts du chemin retour atteinte.")
