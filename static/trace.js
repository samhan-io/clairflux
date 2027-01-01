// SPDX-License-Identifier: GPL-3.0-only

"use strict";

// Une échéance proche est signalée uniquement quand le diagnostic la confirme.
function tlsExpiryNotice(leg) {
  return leg?.expires_soon === true ? "Certificat bientôt expiré · 30 jours ou moins" : "";
}

// Références métier indépendantes de la clé de comparaison locale.
function ruleReference(rule) {
  if (!rule?.id) return "Refus implicite";
  const o = rule.origin;
  if (o?.number)
    return (o.vendor === "FortiGate" ? "Policy ID " : "Règle n° ") + o.number;
  if (o?.ref) return "Réf. " + o.ref;
  return "ID local · " + rule.id;
}
function walkProfile(h) {
  if (h.profile.pipeline === "fortigate_central_nat")
    return "FortiGate · Central NAT";
  if (h.profile.vsys) return "PAN-OS · modèle L3/L4";
  if (h.profile.route_domain !== undefined) return "BIG-IP · modèle L3/L4";
  return "Modèle générique";
}
// Les contextes restent distincts même lorsque leurs adresses se recouvrent.
function contextProfile(profile) {
  if (profile.vdom) return [profile.chassis, "VDOM " + profile.vdom];
  if (profile.vsys)
    return [
      profile.chassis,
      "VSYS " + profile.vsys,
      profile.virtual_router && "Virtual Router " + profile.virtual_router,
    ].filter(Boolean);
  if (profile.route_domain !== undefined && profile.route_domain !== null)
    return [profile.chassis, "Route Domain " + profile.route_domain].filter(
      Boolean,
    );
  return [];
}
function contextTransition(link) {
  if (!link) return null;
  const title =
    link.type === "vsys"
      ? "Inter-VSYS"
      : link.type === "route_domain"
        ? "Inter-Route Domains"
        : "Transition de contexte";
  const reason = {
    parent: "Repli sur le parent",
    member: "Membre hors domaine",
  }[link.reason];
  return {
    title: title + (link.blocked ? " · refusé" : ""),
    lines: [
      link.name,
      link.from && link.to ? link.from + " → " + link.to : "",
      reason,
    ].filter(Boolean),
  };
}
// Les étapes proviennent du moteur, y compris les arrêts avant contrôle suivant.
function packetSteps(h, verbose = false) {
  const rows = [];
  const endpoint = (ip, port) =>
    port ? (ip.includes(":") ? "[" + ip + "]" : ip) + ":" + port : ip;
  for (const [i, step] of h.steps.entries()) {
    const add = (title, ...lines) =>
      rows.push({ title: (verbose ? i + 1 + " · " : "") + title, lines });
    if (step === "policy") {
      const r = h.policy;
      const metadata = r?.origin;
      add(
        ruleReference(r),
        ...(metadata?.number && metadata.ref ? [metadata.ref] : []),
      );
    } else if (step === "route") {
      const r = h.route;
      if (r)
        add(
          "Route · " +
            ({
              connected: "directe",
              static: "statique",
              vdom_transit: "transit",
            }[r.protocol] ||
              r.protocol?.toUpperCase() ||
              (r.next_hop ? "statique" : "directe")),
          r.prefix,
          ...(r.next_hop ? ["→ " + r.next_hop] : []),
        );
      else if (verbose)
        add(
          h.context_link?.reason === "parent"
            ? "Aucune route locale"
            : "Route non résolue",
        );
    } else if (step === "vdom_link") {
      add("Inter-VDOM", h.route.vdom_link + " → " + h.peer_vdom);
    } else if (step === "context_link") {
      const link = contextTransition(h.context_link);
      const sourceZone = h.context_link?.source_zone || h.route?.source_zone;
      const targetZone = h.context_link?.target_zone || h.route?.target_zone;
      if (link)
        add(
          link.title,
          ...link.lines,
          ...(sourceZone ? ["Zone source · " + sourceZone] : []),
          ...(targetZone ? ["Zone cible · " + targetZone] : []),
        );
    } else if (step === "vip") {
      const v = h.virtual,
        m = v?.member;
      if (v)
        add(
          "VIP · " + v.pool,
          endpoint(v.vip, h.input.port),
          ...(m ? ["→ " + endpoint(m.ip, m.port)] : []),
        );
      else if (verbose) add("VIP non résolue");
    } else {
      const t = h.nat.find((t) =>
        step === "dnat" ? t.type === "dnat" : t.type !== "dnat",
      );
      if (t) {
        const addr = (f) =>
          step === "dnat"
            ? endpoint(f.dst, f.port)
            : endpoint(f.src, f.src_port);
        const refs = (t.ids || [t.id]).map((id) =>
          t.origins?.[id]?.number
            ? "n° " + t.origins[id].number + " · " + id
            : id,
        );
        add(
          t.inverse_of
            ? "Inverse du " + t.inverse_of.toUpperCase()
            : t.type.toUpperCase() +
                " · " +
                (step === "dnat" ? "entrée" : "sortie"),
          refs.join(", "),
          addr(t.before),
          "→ " + addr(t.after),
        );
      } else if (verbose)
        add(
          step.toUpperCase() +
            " · " +
            (i === h.steps.length - 1 && (h.candidates || h.missing_binding)
              ? "incertain"
              : "aucun NAT"),
        );
    }
  }
  return rows;
}

// Un emplacement par visite, y compris si le même équipement réapparaît.

function tlsEventText(tls) {
  const event = tls?.event;
  if (!event) return "";
  const source =
    tls.source === "demo"
      ? "Scénario fictif"
      : tls.source === "automatic"
        ? "Événement collecté"
        : "Relevé";
  const cause = event.ambiguous
    ? event.reason || "Cause indéterminée"
    : event.reason || event.code || "Cause indéterminée";
  return [
    source,
    event.side === "client"
      ? "Client → VIP"
      : event.side === "server"
        ? "BIG-IP → serveur"
        : "Côté indéterminé",
    cause,
    event.code,
    event.reference,
    event.observed_at,
  ]
    .filter(Boolean)
    .join(" · ");
}
function drawTrace(
  result,
  walk = false,
  divergence = null,
  isReturn = false,
  stateful = null,
) {
  const { hops, status, flow } = result;

  const n = hops.length,
    start = hops[0]?.input || flow;

  const ok = status === "delivered";

  const reason =
    {
      unknown_transit: "Transit incertain",
      denied: "Refusé",

      loop: "Boucle",

      hop_limit: "Limite de sauts",

      unknown_source: "Départ inconnu",

      ambiguous_source: "Départ ambigu",

      unknown_filter: "Filtrage inconnu",

      unknown_binding: "Liaison inconnue",

      ambiguous_nat: "NAT ambigu",

      unknown_vip: "VIP inconnu",

      no_member: "Aucun membre",

      unknown_member: "Membre incertain",

      no_route: "Route absente",

      ambiguous_route: "Route ambiguë",
    }[status] || "Indéterminé";

  const teal = "#58f0cc",
    navy = "#f4f9ff",
    soft = "#bdd1e3";

  const alert = status === "denied" ? "#ff857c" : "#ffca67";

  const width = Math.max(n === 1 ? 720 : 900, 400 + n * 250);

  let height = 465,
    links = "",
    nodes = "";

  const text = (
    x,

    y,

    value,

    size = 12,

    color = soft,

    weight = 500,

    anchor = "middle",
  ) =>
    `<text x="${x}" y="${y}" text-anchor="${anchor}" font-size="${size}" font-weight="${weight}" fill="${color}">${esc(value)}</text>`;

  // Les extrémités sont plus étroites. Répartir l’espace libre entre les blocs.

  const gap = (width - 360 - n * 210) / (n + 1);

  const position = (i) =>
    i < 0 ? 100 : i === n ? width - 100 : 285 + gap + i * (210 + gap);

  let beyondRefusal = false;
  for (let i = -1; i <= n; i++) {
    const x = position(i),
      y = 128,
      h = hops[i],
      source = i === -1;

    const stop = !ok && i === n - 1,
      pending = beyondRefusal || (!ok && i === n);

    const kind = h ? h.profile.kind : source ? "source" : "target";

    const divergent = isReturn && h && i === divergence;
    const session =
      h && stateful?.checks?.find((item) => item.device === h.device);
    const tls = h?.tls;
    const refused = session?.status === "blocked" || Boolean(tls?.blocked_at);
    const color = refused
      ? "#ff857c"
      : stop
        ? alert
        : divergent
          ? "#ffca67"
          : pending
            ? "#b0c5d9"
            : teal;

    const title = h ? h.device : source ? start.src : flow.dst;

    const subtitle = h
      ? String(i + 1).padStart(2, "0") + "  ·  " + kinds[kind]
      : source
        ? "Source"
        : "Destination";

    const badge = tls?.blocked_at
      ? tls.blocked_at === "client"
        ? "Échec TLS · VIP"
        : "Échec TLS · serveur"
      : refused
        ? "Refus journalisé"
        : divergent
          ? "Divergence"
          : stop
            ? reason
            : pending
              ? "Non confirmée"
              : h
                ? isReturn
                  ? "Routage retour"
                  : h.policy
                    ? "Autorisé"
                    : "Transit"
                : source
                  ? "Départ"
                  : isReturn
                    ? "Route vers réseau"
                    : "Réseau atteint";

    const half = h ? 105 : 80;

    if (i < n) {
      const left = x + half,
        end = left + gap - 4;

      // Après le refus, seul le tracé théorique subsiste.
      beyondRefusal ||= refused;
      const hypothetical = stop || beyondRefusal;

      links += `<path d="M${left} ${y}H${end - 5}" stroke="${hypothetical ? soft : teal}" stroke-width="2.5" ${hypothetical ? 'stroke-dasharray="5 5"' : ""}/>`;

      if (!hypothetical)
        links += `<path d="M${end - 10} ${y - 6}l10 6-10 6z" fill="${teal}"/>`;
      // Signale les changements de contexte, même sans route sélectionnée.
      if (h?.context_link) {
        const transition = contextTransition(h.context_link);
        const linkColor = h.context_link.blocked ? alert : teal;
        const center = (left + end) / 2;
        links += `<g aria-label="${esc([transition.title, ...transition.lines].join(" · "))}"><title>${esc([transition.title, ...transition.lines].join(" · "))}</title><path d="M${center} ${y - 7}l7 7-7 7-7-7z" fill="#192f46" stroke="${linkColor}" stroke-width="2"/></g>`;
      }
    }

    const search = [
      title,

      subtitle,

      badge,

      h?.policy?.id,
      h?.policy?.origin?.number,
      h?.policy?.origin?.ref,
      h?.profile.vdom,
      h?.profile.chassis,
      h?.route?.vdom_link,
      h?.profile.vsys,
      h?.profile.virtual_router,
      h?.profile.route_domain,
      h?.context_link?.name,
      h?.context_link?.from,
      h?.context_link?.to,
      h?.route?.source_zone,
      h?.route?.target_zone,

      h?.route?.prefix,

      h?.virtual?.pool,

      h?.nat

        .map((t) => [t.id, t.type, t.after.src, t.after.dst].join(" "))

        .join(" "),
    ].join(" ");

    let content = `      <path d="M${8 - half} -57h${half * 2 - 16}" stroke="${color}" stroke-width="3"/>

      <rect x="-21" y="-40" width="42" height="42" rx="5" fill="#eff8ff"/>

      <g transform="translate(-16 -35)" color="#103852">${nodeIcon(kind)}</g>

      ${text(0, 23, subtitle, 12, soft, 600)}`;

    let row = 46;

    for (const part of title.match(h ? /.{1,18}/gu : /.{1,17}/gu) || []) {
      content += text(
        0,
        row,
        part,
        !h && part.length > 14 ? 12 : 14,
        navy,
        700,
      );

      row += 18;
    }

    content += text(0, row + 2, badge, 13, color, 700);

    row += 20;

    let bottom = row;

    if (!h) {
      const port = source ? start.src_port : flow.port;

      content += text(
        0,

        row + 4,

        flow.proto.toUpperCase() + (port ? " · " + port : ""),

        13,

        soft,

        600,
      );

      bottom += 19;
    } else {
      let body = "",
        offset = 0;

      // La hauteur dépend du nombre réel de traductions et des adresses IPv6.

      function line(value, accent = false) {
        for (const part of String(value).match(/.{1,25}/gu) || []) {
          offset += 19;

          body += text(
            -90,

            offset,

            part,

            part.length > 23 ? 11 : 12,

            accent ? color : navy,

            accent ? 700 : 500,

            "start",
          );
        }
      }

      function section(label) {
        if (offset) {
          offset += 14;

          body += `<path d="M-90 ${offset}h180" stroke="#38566f"/>`;
        }

        line(label, true);
      }

      for (const item of contextProfile(h.profile)) line(item, true);
      for (const check of stateful?.checks?.filter(
        (item) => item.device === h.device,
      ) || []) {
        section(
          {
            observed: "Session observée",
            blocked: "Refus journalisé",
            risk: "Risque de session",
            unknown: "Session inconnue",
          }[check.status] || "Session inconnue",
        );
        if (divergent && refused) line("Divergence");
        if (check.cluster) line(check.cluster);
        if (check.kind === "replicated") line("Répliquée depuis " + check.peer);
        line(check.message);
        if (check.ref) line(check.ref);
      }
      if (tls) {
        if (tls.event) {
          section(
            tls.event.ambiguous ? "Événement TLS ambigu" : "Événement TLS",
          );
          line(tlsEventText(tls));
        }
        for (const [side, label] of [
          ["client", "Déchiffrement"],
          ["server", "Rechiffrement"],
        ]) {
          const leg = tls[side];
          section(label);
          line(
            leg.status === "skipped"
              ? leg.message
              : leg.enabled === true
                ? leg.profile || "Profil indéterminé"
                : "Non établi",
          );
          if (leg.expired) line("Certificat expiré", true);
          if (tlsExpiryNotice(leg)) line(tlsExpiryNotice(leg), true);
          if (leg.status === "blocked") line(leg.alert, true);
        }
      }
      if (walk && !isReturn) line(walkProfile(h));
      for (const row of packetSteps(h, walk)) {
        section(row.title);
        for (const detail of row.lines) line(detail);
      }
      if (body) {
        content += `<g transform="translate(0 ${row})"><path d="M-104 0H104" stroke="#446179"/>${body}</g>`;

        bottom += offset + 15;
      }
    }

    nodes += `<g class="path-node" data-path-index="${i}" data-search="${esc(search)}" role="button" tabindex="0" aria-label="${esc([subtitle, title, badge].join(", "))}" transform="translate(${x} ${y})" cursor="pointer">

      <title>${esc(stop ? result.message : title)}</title>

      <rect x="${-half}" y="-57" width="${half * 2}" height="${bottom + 57}" rx="6" fill="#192f46" stroke="${stop ? color : "#446179"}"/>

      ${content}`;

    height = Math.max(height, y + bottom + 32);

    nodes += "</g>";
  }

  return {
    html: `<g font-family="Inter, Segoe UI, sans-serif">${links}${nodes}</g>`,

    width,

    height,
  };
}
