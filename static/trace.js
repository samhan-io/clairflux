// SPDX-License-Identifier: GPL-3.0-only

"use strict";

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
  return h.profile.pipeline === "fortigate_central_nat"
    ? "FortiGate · Central NAT"
    : "Modèle générique";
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
      else if (verbose) add("Route non résolue");
    } else if (step === "vdom_link") {
      add("Inter-VDOM", h.route.vdom_link + " → " + h.peer_vdom);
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
          t.type.toUpperCase() +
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

function drawTrace(result, walk = false) {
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

  const clip = (s, max = 19) =>
    String(s).length > max ? String(s).slice(0, max - 1) + "…" : s;

  // Les extrémités sont plus étroites. Répartir l’espace libre entre les blocs.

  const gap = (width - 360 - n * 210) / (n + 1);

  const position = (i) =>
    i < 0 ? 100 : i === n ? width - 100 : 285 + gap + i * (210 + gap);

  for (let i = -1; i <= n; i++) {
    const x = position(i),
      y = 128,
      h = hops[i],
      source = i === -1;

    const stop = !ok && i === n - 1,
      pending = !ok && i === n;

    const kind = h ? h.profile.kind : source ? "source" : "target";

    const color = stop ? alert : pending ? "#b0c5d9" : teal;

    const title = h ? h.device : source ? start.src : flow.dst;

    const subtitle = h
      ? String(i + 1).padStart(2, "0") + "  ·  " + kinds[kind]
      : source
        ? "Source"
        : "Destination";

    const badge = stop
      ? reason
      : pending
        ? "Non confirmée"
        : h
          ? h.policy
            ? "Autorisé"
            : "Transit"
          : source
            ? "Départ"
            : "Réseau atteint";

    const half = h ? 105 : 80;

    if (i < n) {
      const left = x + half,
        end = left + gap - 4;

      // Le dernier segment reste sans flèche si le réseau n’est pas atteint.

      links += `<path d="M${left} ${y}H${end - 5}" stroke="${stop ? soft : teal}" stroke-width="2.5" ${stop ? 'stroke-dasharray="5 5"' : ""}/>`;

      if (!stop)
        links += `<path d="M${end - 10} ${y - 6}l10 6-10 6z" fill="${teal}"/>`;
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

    for (const part of h ? [clip(title, 18)] : title.match(/.{1,14}/g)) {
      content += text(0, row, part, 14, navy, 700);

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
        for (const part of String(value).match(/.{1,23}/gu) || []) {
          offset += 19;

          body += text(
            -90,

            offset,

            part,

            12,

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

      if (h.profile.vdom)
        line(h.profile.chassis + " · " + h.profile.vdom, true);
      if (walk) line(walkProfile(h));
      for (const row of packetSteps(h, walk)) {
        section(clip(row.title, 24));
        for (const detail of row.lines) line(clip(detail, 48));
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
