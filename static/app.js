"use strict";
const $ = (s) => document.querySelector(s);
const esc = (v) =>
  String(v).replace(/[&<>"']/g, (c) => "&#" + c.charCodeAt(0) + ";");
// Le ticket est une référence facultative, sans accès automatique au système externe.
const ticketField = () => '<label>Référence du ticket (facultative)<input name="ticket" maxlength="80" pattern="[A-Za-z0-9](?:[A-Za-z0-9._:]|/|-){0,79}" title="Commencez par une lettre ou un chiffre. Utilisez ensuite lettres, chiffres, point, tiret, souligné, deux-points ou barre oblique."></label><label>Fin d’exception (facultative, jour UTC inclus)<input name="expires_on" type="date"></label>';
const names = [
  "Vue d’ensemble",
  "Règles",
  "Alertes",
  "Simulateur",
  "Changements",
  "Journal",
  "Cartographie",
  "Conformité",
];
const paths = [
  "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
  "M3 5h18v14H3z M3 10h18 M3 15h18 M9 5v14",
  "M12 3 2 21h20z M12 9v5 M12 17v.2",
  "M3 7h17l-4-4 M21 17H4l4 4",
  "M6 3v12a4 4 0 1 0 4 4M6 10c0 5 12 4 12-2 M15 5a3 3 0 1 0 6 0 3 3 0 1 0-6 0",
  "M4 5v5h5 M4 10a9 9 0 1 1 1 7 M12 7v6l4 2",
  "M4 5h6v6H4z M14 13h6v6h-6z M10 8h4v8",
  "M5 3h14v18H5z M8 8h8 M8 12h8 M8 16h5",
  "M4 15v5h16v-5 M12 3v12 M7 8l5-5 5 5",
  "M4 15v5h16v-5 M12 3v12 M7 10l5 5 5-5",
  "M3 4h18v7H3z M3 14h18v7H3z M7 7h1 M7 17h1",
];
const icon = (i) =>
  `<svg aria-hidden="true" width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="${paths[i]}"/></svg>`;
const kinds = {
  firewall: "Pare-feu",
  router: "Routeur",
  switch_l3: "Switch L3",
  bigip: "BIG-IP",
  load_balancer: "Répartiteur",
  gateway: "Passerelle",
  other: "Autre",
  unknown: "Équipement inconnu",
};
const levels = { high: "Élevée", medium: "Moyenne", low: "Faible" };
const titles = {
  "broad-access": "Accès étendu",
  duplicate: "Doublon",
  shadowed: "Règle masquée",
  "logging-disabled": "Journalisation inactive",
  "owner-missing": "Responsable absent",
};
const states = {
  accepted: "Acceptée",
  rejected: "Refusée",
  pending: "En attente",
  stale: "Obsolète",
};
const box = $("dialog"),
  content = $("#content");
let state,
  session,
  devices,
  pending,
  page = 0,
  timer;
async function api(route, body = {}) {
  // La démonstration publique n'envoie aucune requête de politique.
  if (window.preview) {
    const sample = window.preview;
    if (route === "session" || route === "state") return sample[route];
    if (route === "trace") {
      const result = structuredClone(
        (body.multipath ? sample.alternatives : sample.samples)[body.scenario],
      );
      if (!body.roundtrip) {
        for (const path of result.paths || [result]) {
          delete path.return_analysis;
          delete path.return_paths;
        }
      }
      return result;
    }
    if (route === "review") return sample.reviews[body.id];
    const record = sample.samples[body.device + "/" + body.port];
    if (
      !record ||
      body.src !== "10.10.1.5" ||
      body.dst !== "10.20.0.10" ||
      body.proto !== "tcp"
    )
      throw Error(
        "Démo préenregistrée · gardez les adresses proposées et choisissez TCP 443, 22 ou 53.",
      );
    return record[body.candidate ? "after" : route];
  }
  const res = await fetch("/api/" + route, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const result = await res.json();
  if (!res.ok) {
    if (res.status === 401 && route !== "login") {
      if (box.open) box.close();
      loginView();
    }
    throw Error(result.error || "La requête a échoué.");
  }
  return result;
}
function error(e) {
  const el = $("[role=alert]");
  (box.open ? box : document.body).append(el);
  el.textContent = e.message;
  el.hidden = false;
  clearTimeout(timer);
  timer = setTimeout(() => (el.hidden = true), 6500);
}
function modal(title, html) {
  document.body.append($("[role=alert]"));
  box.innerHTML = `<div class="line"><h2>${esc(title)}</h2><button aria-label="Fermer" id="close">×</button></div>${html}`;
  $("#close").onclick = () => box.close();
  if (!box.open) box.showModal();
}
const chip = (label, type = "") =>
  `<span class="chip ${type}">${esc(label)}</span>`;
const btn = (i, s) => `<button class="link" data-page="${i}">${s} →</button>`;
const table = (cols, rows) =>
  rows.length
    ? `<div class="scroll"><table><thead><tr>${cols.map((c) => "<th>" + c + "</th>").join("")}</tr></thead><tbody>${rows.map((r) => "<tr>" + r.map((c) => "<td>" + c + "</td>").join("") + "</tr>").join("")}</tbody></table></div>`
    : '<p class="empty">Aucun élément à afficher.</p>';
const opts = (arr) => arr.map((x) => `<option>${esc(x)}</option>`).join("");
const field = (name, label, value = "") =>
  `<label>${label}<input required name="${name}" value="${esc(value)}"></label>`;
const canPropose = () => state.permissions.propose;
const canDecide = (v) =>
  state.role === "demo" ||
  (state.permissions.decide && v.author !== state.user);
async function refresh(i = page) {
  session = await api("session");
  if (!session.user) return loginView();
  state = await api("state");
  devices = [
    ...new Set([
      ...state.rules.map((r) => r.device),
      ...((state.graph && state.graph.nodes) || [])
        .filter((n) => n.type === "device")
        .map((n) => n.label),
    ]),
  ];
  pending = state.history.filter((v) => v.status === "pending");
  const rank = Object.keys(levels);
  state.findings.sort(
    (a, b) => rank.indexOf(a.severity) - rank.indexOf(b.severity),
  );
  $("#account").textContent = `${session.user} · ${session.role}`;
  $("#logout").hidden = session.role === "demo";
  $("#mode").textContent =
    session.role === "demo" ? "●  Démonstration" : "●  Mode serveur";
  if (window.preview) {
    $("#logout").hidden = true;
    $("#account").innerHTML =
      '<a href="../">Retour au site</a> · Lecture seule';
    $("#mode").textContent = "● Démo publique";
  }
  $("#export").hidden = false;
  $("#import").hidden = !canPropose();
  show(i);
}
function loginView() {
  document.body.classList.remove("mapping");
  state = null;
  $("nav").replaceChildren();
  $("h1").textContent = "Connexion";
  $("#version").textContent = "CLAIRFLUX";
  $("#account").textContent = "";
  $("#mode").textContent = "●  Mode serveur";
  $("#logout").hidden = true;
  $("#import").hidden = true;
  $("#export").hidden = true;
  content.innerHTML = `<section class="login"><form><h2>Se connecter</h2><label>Identifiant<input name="username" autocomplete="username" required></label><label>Mot de passe<input name="password" type="password" autocomplete="current-password" required></label><button class="primary">Connexion</button></form></section>`;
  content.querySelector("form").onsubmit = async (e) => {
    e.preventDefault();
    await api("login", Object.fromEntries(new FormData(e.target)));
    await refresh(0);
  };
}
function show(i) {
  document.body.classList.toggle("mapping", i === 6);
  page = i;
  $("nav").innerHTML = names
    .map(
      (n, k) =>
        `<button data-page="${k}" aria-label="${n}" title="${n}" class="${i === k ? "active" : ""}">${icon(k)}${n}</button>`,
    )
    .join("");
  $("h1").textContent = names[i];
  $("#version").textContent =
    (state.demo ? "DÉMONSTRATION" : "POLITIQUE LOCALE") +
    "   /   VERSION " +
    state.current;
  [
    dashboard,
    () => list(false),
    () => list(true),
    simulation,
    () => historyView(true),
    () => historyView(false),
    mapping,
    compliance,
  ][i]();
  if (i === 3 && content.querySelector("form")) {
    const inventory = [...new Set(state.rules.map((r) => r.device))];
    $("form select[name=device]").innerHTML = opts(inventory);
    if (!inventory.length)
      content.innerHTML =
        "<section><p>Aucune politique importée.</p></section>";
  }
  if (window.preview && i === 3) {
    const form = content.querySelector("form");
    form.insertAdjacentHTML(
      "afterbegin",
      "<p>Démo préenregistrée · choisissez un équipement et un port TCP parmi 443, 22 et 53.</p>",
    );
    for (const name of ["src", "dst", "proto"])
      form.elements[name].setAttribute("inert", "");
    form.elements.port.outerHTML =
      '<select name="port">' + opts(["443", "22", "53"]) + "</select>";
  }
  window.scrollTo(0, 0);
}
// Seules les associations explicites par identifiant alimentent les filtres.
function dashboard(scope = {}) {
  const registry = new Map((state.registry || []).map((row) => [row.id, row]));
  const sampleSites =
    state.demo && state.current === 1
      ? new Map([
          ["FW-PAR-01", "Paris"],
          ["FW-NTE-01", "Nantes"],
          ["FW-LYS-01", "Lyon"],
          ["FG-LAN", "Laboratoire"],
          ["FG-DMZ", "Laboratoire"],
          ["PA-Users", "Laboratoire"],
          ["PA-Apps", "Laboratoire"],
          ["F5-RD0", "Laboratoire"],
          ["F5-RD10", "Laboratoire"],
          ["F5-RD20", "Laboratoire"],
        ])
      : new Map();
  const rows = [...new Set([...devices, ...registry.keys()])].map((id) => {
    const item = registry.get(id);
    const technology =
      state.topology.profiles[id]?.technology || item?.technology;
    return {
      id,
      site: item?.site || sampleSites.get(id) || "Non renseigné",
      vendor: state.vendors[technology] || "Non renseigné",
    };
  });
  const selected = rows.filter((row) =>
    Object.entries(scope).every(([key, value]) => !value || row[key] === value),
  );
  const names = new Set(selected.map((row) => row.id));
  const active = devices.filter((id) => names.has(id));
  const f = state.findings.filter((row) => names.has(row.device)),
    r = state.rules.filter((row) => names.has(row.device));
  const selector = (key, label, all) =>
    `<label>${label}<select id="scope-${key}"><option value="">${all}</option>${[
      ...new Set(rows.map((row) => row[key])),
    ]
      .sort()
      .map(
        (v) =>
          `<option value="${esc(v)}" ${scope[key] === v ? "selected" : ""}>${esc(v)}</option>`,
      )
      .join("")}</select></label>`;
  const cleanup = [
    ["Masquées", f.filter((x) => x.code === "shadowed")],
    ["Doublons", f.filter((x) => x.code === "duplicate")],
    ["Désactivées", r.filter((x) => !x.enabled)],
  ];
  const metrics = cleanup.map(([, items]) => items.length);
  const recent = [...registry.values()]
    .filter((item) => names.has(item.id))
    .slice(0, 5);
  const bySite = new Map();
  for (const item of selected)
    bySite.set(item.site, (bySite.get(item.site) || 0) + 1);
  const counts = Object.keys(levels).map(
    (l) => f.filter((x) => x.severity === l).length,
  );
  const pct = (n) => (100 * n) / (f.length || 1);
  const max = Math.max(
    1,
    ...active.map((d) => r.filter((x) => x.device === d).length),
  );
  content.innerHTML = `<section class="scope-bar">${selector("site", "Site", "Tous les sites")}${selector("vendor", "Constructeur", "Tous les constructeurs")}${selector("id", "Équipement", "Tous les équipements")}${state.role === "admin" ? '<button id="review-access">Revue des accès</button>' : ""}<button class="link" id="scope-reset">Réinitialiser</button><button class="primary" data-page="6">Suivre un chemin IP →</button></section><div class="metrics">${[
    state.registered === undefined
      ? [10, "Équipements", active.length, 1]
      : [
          10,
          "Équipements inscrits",
          selected.filter(
            (item) => registry.has(item.id) && !registry.get(item.id).archived,
          ).length,
          null,
        ],
    [1, "Règles actives", r.filter((x) => x.enabled).length, 1],
    [2, "Alertes", f.length, 2],
    [4, "Demandes globales", pending.length, 4],
  ]
    .map(
      ([k, n, v, p]) =>
        `<button ${p === null ? 'id="registry-open"' : 'data-page="' + p + '"'}><span>${icon(k)}</span><div>${n}<strong>${v}</strong></div></button>`,
    )
    .join("")}</div>
 <div class="split"><section><div class="line"><h2>Gravité des alertes</h2></div>
 <div class="chart"><div class="ring" style="background:${f.length ? "conic-gradient(#e75c60 " + pct(counts[0]) + "%, #f2ad45 0 " + pct(counts[0] + counts[1]) + "%, #5291dc 0)" : "#eee"}"><div><strong>${f.length}</strong>alertes</div></div>
 <div class="legend">${Object.entries(levels)
   .map(([k, n], i) => `<div><i class="${k}"></i>${n}<b>${counts[i]}</b></div>`)
   .join("")}</div></div></section>
 <section><div class="line"><h2>Règles par équipement</h2>${btn(1, "Inventaire")}</div><div class="bars">${active
   .map((d) => {
     const a = r.filter((x) => x.device === d);
     return `<button data-device="${devices.indexOf(d)}">${esc(d)}<b>${a.length}</b><div><div style="width:${(100 * a.length) / max}%"></div></div></button>`;
   })
   .join("")}</div></section></div>
 <div class="split"><section><div class="line"><h2>Règles à examiner</h2></div>
 <div class="bars cleanup">${cleanup.map(([title, items], i) => `<button data-cleanup="${i}" ${items.length ? "" : "disabled"}>${title}<b>${items.length}</b><div><div style="width:${(100 * items.length) / Math.max(1, ...metrics)}%"></div></div></button>`).join("")}</div></section>
 <section><div class="line"><h2>${state.demo ? "Équipements par site" : "Dernières fiches modifiées"}</h2></div><div class="revision-feed">${state.demo ? [...bySite].map(([site, n]) => `<button data-site="${esc(site)}">${esc(site)} · <b>${n}</b></button>`).join("") : recent.map((item) => `<button data-card="${esc(item.id)}"><b>${esc(item.id)}</b> · Rév. ${item.revision} ${item.archived ? "· Archivé" : ""}<small>${esc(item.changed_by || "—")} · ${esc(item.changed_at || "—")}</small></button>`).join("") || "Aucune révision de fiche pour cette sélection."}</div></section></div>
 <section><div class="line"><h2>Versions de politique · tous les sites</h2>${btn(5, "Journal")}</div>${table(
   ["Version", "Motif", "Ticket", "Auteur", "Création UTC", "État"],
   state.history
     .slice(0, 5)
     .map((v) => [
       String(v.id),
       esc(v.note),
       esc(v.ticket || "—"),
       esc(v.author || "—"),
       esc(v.created),
       esc(states[v.status]),
     ]),
 )}</section>
 <section><div class="line"><h2>Alertes prioritaires</h2>${btn(2, "Tout voir")}</div>${alerts(f.slice(0, 5))}</section>`;
  for (const key of ["site", "vendor", "id"])
    $("#scope-" + key).onchange = (e) =>
      dashboard({ ...scope, [key]: e.target.value });
  $("#scope-reset").onclick = () => dashboard();
  const open = (id = "") => equipmentRegistry(id).catch(error);
  if ($("#review-access")) $("#review-access").onclick = () => accessReview(90);
  if ($("#registry-open")) {
    $("#registry-open strong").id = "registry-count";
    $("#registry-open").onclick = () => open();
  }
  for (const button of content.querySelectorAll("[data-site]"))
    button.onclick = () => dashboard({ ...scope, site: button.dataset.site });
  for (const button of content.querySelectorAll("[data-card]"))
    button.onclick = () => open(button.dataset.card);
  for (const button of content.querySelectorAll("[data-cleanup]"))
    button.onclick = () => {
      const [label, items] = cleanup[+button.dataset.cleanup];
      modal(
        label,
        table(
          ["Équipement", "Règle", ""],
          items.map((x) => [esc(x.device), esc(x.id), detailButton(x)]),
        ),
      );
    };
}
function alerts(rows) {
  return table(
    ["Gravité", "Constat", "Équipement", "Règle", ""],
    rows.map((f) => [
      chip(levels[f.severity], f.severity),
      titles[f.code],
      esc(f.device),
      esc(f.id),
      detailButton(f),
    ]),
  );
}
function detailButton(x) {
  const index = state.rules.findIndex(
    (r) => r.device === x.device && r.id === x.id,
  );
  return `<button class="link" data-rule="${index}">Détails →</button>`;
}
function list(isAlert) {
  content.innerHTML = `<section><div class="filters"><input type="search" placeholder="Rechercher…" aria-label="Rechercher"><select aria-label="Équipement"><option value="">Tous les équipements</option>${opts(devices)}</select><select id="type" aria-label="Filtre"><option value="">${isAlert ? "Toutes les gravités" : "Tous les états"}</option>${opts(isAlert ? Object.values(levels) : ["Actives", "Désactivées"])}</select>${isAlert || !canPropose() || !devices.length ? "" : '<button id="add">Ajouter une règle</button>'}</div><div id="rows"></div></section>`;
  function filter() {
    const q = $("input").value.toLowerCase(),
      d = $("select").value,
      t = $("#type").value;
    const rows = (isAlert ? state.findings : state.rules).filter(
      (x) =>
        (!d || d === x.device) &&
        (!t ||
          t ===
            (isAlert
              ? levels[x.severity]
              : x.enabled
                ? "Actives"
                : "Désactivées")) &&
        [...Object.values(x), ...Object.values(x.origin || {}), titles[x.code]]
          .join(" ")
          .toLowerCase()
          .includes(q),
    );
    $("#rows").innerHTML = isAlert
      ? alerts(rows)
      : table(
          [
            "Équipement",
            "Règle",
            "Source",
            "Destination",
            "Service",
            "Action",
            "",
          ],
          rows.map((r) => [
            esc(r.device),
            esc(r.origin ? ruleReference(r) : r.id),
            esc(r.src),
            esc(r.dst),
            esc(r.proto.toUpperCase() + " / " + r.port),
            !r.enabled
              ? chip("Désactivée")
              : r.action === "allow"
                ? chip("Autoriser", "good")
                : chip("Refuser", "high"),
            detailButton(r),
          ]),
        );
  }
  if (!isAlert && canPropose() && devices.length) $("#add").onclick = addRule;
  $(".filters").oninput = filter;
  filter();
}
// Le rang est local à chaque équipement, même si les lignes importées sont entrelacées.
function addRule() {
  modal(
    "Proposer une règle",
    `<form><div class="pair"><label>Équipement<select name="device">${opts(devices)}</select></label>
 ${field("id", "Identifiant")}${field("src", "Source IPv4 ou IPv6 / CIDR")}${field("dst", "Destination IPv4 ou IPv6 / CIDR")}
 <label>Protocole<select name="proto">${opts(["tcp", "udp", "any"])}</select></label>
 ${field("port", "Port ou plage", "443")}<label>Action<select name="action"><option value="deny">Refuser</option><option value="allow">Autoriser</option></select></label>
 <label>Insérer avant<select name="pos"></select></label></div>
 ${field("owner", "Responsable")}${field("note", "Motif")}${ticketField()}<p>La règle sera active et journalisée dans la proposition.</p><button class="primary">Préparer la comparaison</button></form>`,
  );
  const form = $("dialog form"),
    f = form.elements;
  f.device.onchange = () => {
    f.pos.innerHTML =
      state.rules
        .map((r, i) =>
          r.device === f.device.value
            ? `<option value="${i}">${esc(r.id)}</option>`
            : "",
        )
        .join("") +
      '<option selected value="' +
      state.rules.length +
      '">Fin de liste</option>';
  };
  f.device.onchange();
  form.onsubmit = (e) => {
    e.preventDefault();
    const { pos, note, ticket, expires_on, ...rule } = Object.fromEntries(new FormData(form));
    const rows = state.rules.slice();
    rows.splice(Number(pos), 0, { ...rule, enabled: true, log: true });
    return propose({
      kind: "json",
      editing: true,
      text: JSON.stringify(rows),
      note,
      ticket, expires_on,
    });
  };
}
function simulation() {
  if (!devices.length) {
    content.innerHTML =
      '<section><p class="section-copy">Aucun équipement disponible. Importez une politique pour commencer.</p></section>';
    return;
  }
  content.innerHTML = `<section><div class="line"><h2>Tester un flux IPv4 ou IPv6</h2></div><form><label>Équipement<select name="device">${opts(devices)}</select></label><div class="pair">${field("src", "Adresse source", "10.10.1.5")}${field("dst", "Adresse de destination", "10.20.0.10")}<label>Protocole<select name="proto">${opts(["tcp", "udp"])}</select></label>${field("port", "Port de destination", "443")}</div><label>Comparer à une demande<select name="candidate"><option value="">Politique active uniquement</option>${pending.map((v) => `<option value="${v.id}">N° ${v.id} · ${esc(v.note)}</option>`).join("")}</select></label><button class="primary">Simuler</button><div id="result"></div><p>Première règle active correspondante sur un seul équipement. Routage et NAT exclus.</p></form></section>`;
  $("form").oninput = () => $("#result").replaceChildren();
  $("form").onsubmit = async (e) => {
    e.preventDefault();
    $("#result").replaceChildren();
    const form = e.target;
    const values = new FormData(form);
    const { candidate, ...data } = Object.fromEntries(values);
    const r = await api("simulate", { ...data, base: state.current });
    const after = candidate
      ? await api("simulate", {
          ...data,
          base: state.current,
          candidate: Number(candidate),
        })
      : null;
    if (
      !form.isConnected ||
      JSON.stringify([...new FormData(form)]) !== JSON.stringify([...values])
    )
      return;
    $("#result").innerHTML =
      "Version active · " +
      (r.action === "allow"
        ? chip("Autorisé", "good")
        : chip("Refusé", "high")) +
      (r.id
        ? " &nbsp; " +
          esc(ruleReference(r)) +
          " " +
          detailButton({ ...r, device: data.device })
        : " &nbsp; Refus implicite");
    if (after)
      $("#result").innerHTML +=
        "<p>Proposition · " +
        (after.action === "absent"
          ? "Équipement absent"
          : (after.action === "allow"
              ? chip("Autorisé", "good")
              : chip("Refusé", "high")) +
            " " +
            esc(ruleReference(after))) +
        "</p>";
  };
}
function historyView(queue) {
  content.innerHTML = `<section><div class="line"><h2>${queue ? "Demandes en attente" : "Historique local"}</h2><button id="refresh">Actualiser</button></div>${table(
    ["N°", "Création (UTC)", "Auteur", "Motif", "Ticket", "Fin UTC incluse", "Décision", "Décideur", ""],
    (queue ? pending : state.history).map((v) => [
      v.id,
      esc(v.created),
      esc(v.author || "—"),
      esc(v.note),
      esc(v.ticket || "—"),
      v.expired ? chip("Échue · " + esc(v.expires_on), "high") : esc(v.expires_on || "—"),
      chip(states[v.status], v.status === "accepted" ? "good" : ""),
      esc(v.decider || "—"),
      `<button class="link" data-review="${v.id}">Examiner →</button>`,
    ]),
  )}</section>`;
  $("#refresh").onclick = () => refresh();
}
function download(data, name) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(
    new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }),
  );
  link.download = name + ".json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}
function importer() {
  modal(
    "Importer une politique",
    `<form><label>Format<select name="kind">${["json", "csv", "asa", "iptables", "fortigate", "panos", "checkpoint", "stormshield", "snapshot"].map((k, i) => `<option value="${k}">${["JSON ClairFlux", "CSV ClairFlux", "Cisco ASA · ACL extended", "iptables-save · FORWARD", "FortiGate", "Palo Alto PAN-OS", "Check Point", "Stormshield", "Relevé multiconstructeur · JSON"][i]}</option>`).join("")}</select></label>
 <label hidden id="device">Nom de l’équipement<input name="device"></label>
 <label>Fichier UTF-8<input type="file" required></label>
 <label>Motif de la demande<input name="note" required maxlength="180"></label>
 ${ticketField()}
 ${state.demo ? "<p>Accepter cet import remplacera toute la démonstration.</p>" : '<label><input type="checkbox" name="replace"> Remplacer tout l’inventaire et effacer la topologie</label><p>Par défaut, seuls les équipement du fichier sont remplacés intégralement.</p>'}
 <button class="primary">Préparer la comparaison</button></form>`,
  );
  const form = $("dialog form");
  form.onchange = () => {
    const needed = [
      "asa",
      "iptables",
      "fortigate",
      "panos",
      "checkpoint",
      "stormshield",
      "snapshot",
    ].includes(form.elements.kind.value);
    const single = form.elements.kind.value === "snapshot";
    if (form.elements.replace) {
      form.elements.replace.disabled = single;
      if (single) form.elements.replace.checked = false;
    }
    $("#device").hidden = !needed;
    form.elements.device.required = needed;
  };
  form.onsubmit = async (e) => {
    e.preventDefault();
    const file = $("dialog [type=file]").files[0];
    if (file.size > 2000000) throw Error("Fichier trop volumineux.");
    const text = new TextDecoder("utf-8", { fatal: true }).decode(
      await file.arrayBuffer(),
    );
    await propose({ ...Object.fromEntries(new FormData(form)), text });
  };
}
async function propose(data) {
  const r = await api("propose", { ...data, base: state.current });
  box.close();
  await refresh(4);
  await review(r.id);
}
async function review(id) {
  const v = state.history.find((x) => x.id === id);
  const r = await api("review", { id });
  modal(
    "Demande n° " + id,
    `<p>${esc(v.note)} · ${states[v.status]} · base n° ${v.base}</p>
 <p>Ticket · ${esc(v.ticket || "Non renseigné")}</p>
 ${r.expires_on ? `<p>Exception jusqu’au ${esc(r.expires_on)} UTC inclus. ${r.expired ? chip("Échue", "high") : ""} Aucun retrait automatique.</p>` : ""}
 ${v.status === "accepted" && v.base ? `<h3>Justificatifs de déploiement</h3><p>Références déclarées, sans vérification sur équipement.</p>
 ${(r.evidence || []).map(x => `<p>${esc(x.reference)} · ${esc(x.actor)} · ${esc(x.recorded)} UTC</p>`).join("") || "<p>Aucune référence.</p>"}
 ${["reviewer", "admin"].includes(state.role) ? '<form id="deployment"><label>Référence externe<input name="reference" maxlength="80" required></label><button>Ajouter le justificatif</button></form>' : ""}` : ""}
 <p>${r.diff.length} différences · ${r.findings.length} alertes dans la proposition · ${v.decided ? esc(v.decided) + " UTC" : ""}</p>
 <details><summary>Alertes de la version</summary>${r.findings.map((f) => `<p>${chip(levels[f.severity], f.severity)} ${esc(f.device + " / " + f.id + " · " + f.message)}</p>`).join("")}</details>
 ${r.diff.map((d) => `<details><summary>${d.before ? (d.after ? "Modification" : "Suppression") : "Ajout"} · ${esc(d.device + " / " + d.id)}</summary><pre>${esc(JSON.stringify({ avant: d.before, après: d.after }, null, 2))}</pre></details>`).join("")}
 ${r.topology !== undefined ? `<details><summary>Topologie avant / après</summary><pre>${esc(JSON.stringify({ avant: r.previous_topology, après: r.topology }, null, 2))}</pre></details>` : ""}
 ${r.report !== undefined ? `<details><summary>Rapport de conformité</summary><pre>${esc(JSON.stringify(r.report, null, 2))}</pre></details>` : ""}
 <div class="actions"><button id="save">Exporter</button>${v.status === "pending" && canDecide(v) ? '<button data-status="rejected">Refuser</button><button class="primary" data-status="accepted">Accepter localement</button>' : v.status !== "pending" && id !== state.current && canPropose() ? '<button id="restore">Proposer cette version</button>' : ""}</div>`,
  );
  if (r.expired) box.querySelector('[data-status="accepted"]')?.remove();
  if ($("#deployment")) $("#deployment").onsubmit = async (e) => {
    e.preventDefault();
    await api("record_deployment", { id, base: state.current, reference: e.target.elements.reference.value });
    box.close();
    await review(id);
  };
  $("#save").onclick = () => download(r.rules, "clairflux-" + id);
  if ($("#restore"))
    $("#restore").onclick = () => {
      modal("Proposer cette version", `<form>${ticketField()}<button class="primary">Préparer la comparaison</button></form>`);
      ($("dialog form").onsubmit = (e) => {
        e.preventDefault();
        return propose({ kind: "restore", id, note: "Reprise de la version " + id, expires_on: e.target.elements.expires_on.value, ticket: e.target.elements.ticket.value });
      });
    };
  box.querySelectorAll("[data-status]").forEach(
    (b) =>
      (b.onclick = async () => {
        await api("decide", {
          status: b.dataset.status,
          id,
          base: state.current,
        });
        box.close();
        await refresh(5);
      }),
  );
}

// Un relevé absent ne permet pas de conclure à l’inactivité du compte.
async function accessReview(days) {
  const report = await api("access_review", { days });
  const labels = { recent: "Dans la période", older: "Antérieure", unknown: "Inconnue", disabled: "Compte désactivé" };
  modal("Revue des accès", `<form id="access-period"><label>Période en jours<input name="days" type="number" min="1" max="3650" required value="${days}"></label><button>Actualiser la revue</button></form>
    <p>Comptes de tous les sites au ${esc(report.reviewed_at)}. Une trace absente ne prouve pas l’inactivité.</p>
    ${table(["Compte", "Rôle", "Source", "Accès", "Dernière trace UTC", "Activité"], report.accounts.map(a => [
      esc(a.name), esc(a.role), esc(a.provider), a.collector ? "Collecte" : a.web ? "Web" : "Aucun",
      esc(a.last_evidence_utc || "—"), esc(labels[a.activity])
    ]))}`);
  $("#access-period").onsubmit = (e) => {
    e.preventDefault();
    const period = Number(e.target.elements.days.value);
    box.close();
    return accessReview(period);
  };
}

async function equipmentRegistry(search = "") {
  const data = await api("equipment", {});
  const catalog = Array.isArray(data.catalog)
    ? data.catalog
    : data.catalog.items || data.catalog.technologies || [];
  const admin = state.permissions.equipment_write;
  modal(
    "Équipements",
    `<p>Registre indépendant des collectes et de la topologie. Les modifications ne déclenchent aucune synchronisation.</p><div class="equipment-tools"><input type="search" id="equipment-search" placeholder="Rechercher un équipement" aria-label="Rechercher un équipement">${admin ? '<button id="equipment-add" type="button">Ajouter</button>' : ""}</div><div id="equipment-list"></div><div id="equipment-form"></div>`,
  );
  const products = new Map(
    catalog.map((t) => [t.id, t.vendor + " · " + t.product]),
  );
  $("#equipment-search").value = search;
  async function updateDashboard() {
    const snapshot = await api("state");
    if (!state) return;
    state.registry = snapshot.registry;
    if (snapshot.current === state.current) state.report = snapshot.report;
    state.registered = snapshot.registered;
    if (page === 0) dashboard();
  }
  let items = data.items;
  const supported = new Set([
    "f5-bigip-ltm",
    "fortinet-fortigate",
    "palo-alto-panos",
    "stormshield-sns",
  ]);
  function show() {
    const q = $("#equipment-search").value.trim().toLowerCase();
    const rows = items.filter((item) =>
      Object.values(item).some((value) =>
        String(value).toLowerCase().includes(q),
      ),
    );

    $("#equipment-list").innerHTML = rows.length
      ? `<div class="equipment-list">${rows.map((item, i) => `<article><strong>${esc(item.id)}</strong> ${item.archived ? "· Archivé" : ""}<p>${esc(products.get(item.technology) || item.technology)} · ${esc(item.host.includes(":") ? "[" + item.host + "]" : item.host)}:${item.port} · Rév. ${item.revision} · ${esc(item.transport.toUpperCase())}</p><p>${esc([item.model, item.release, item.site, item.context].filter(Boolean).join(" · "))}</p><div class="equipment-actions"><button type="button" data-equipment-history="${i}">Historique</button> ${state.role === "admin" && item.technology === "f5-bigip-ltm" && item.transport === "api" && !item.archived ? `<button type="button" data-equipment-tls="${i}">Collecte TLS</button>` : ""} ${state.role === "admin" && item.transport === "api" && !item.archived && supported.has(item.technology) ? `<button type="button" data-device-schedule="${i}">Identifiants et planification</button> <button type="button" data-device-test="${i}">Tester la connexion</button> <button type="button" data-device-collect="${i}">Collecter maintenant</button>` : ""} ${admin ? `<button type="button" data-equipment-edit="${i}">Modifier</button> <button type="button" data-equipment-archive="${i}">${item.archived ? "Restaurer" : "Archiver"}</button>` : ""}</div></article>`).join("")}</div>`
      : "<p>Aucun équipement trouvé.</p>";
    for (const b of box.querySelectorAll("[data-device-schedule]"))
      b.onclick = () => scheduleConfig(rows[+b.dataset.deviceSchedule]).catch(error);
    for (const b of box.querySelectorAll("[data-device-test]"))
      b.onclick = () =>
        deviceAction(rows[+b.dataset.deviceTest], "device_test").catch(error);
    for (const b of box.querySelectorAll("[data-device-collect]"))
      b.onclick = () =>
        deviceAction(rows[+b.dataset.deviceCollect], "device_collect").catch(error);
    for (const b of box.querySelectorAll("[data-equipment-tls]"))
      b.onclick = () => tlsConfig(rows[+b.dataset.equipmentTls]).catch(error);
    for (const b of box.querySelectorAll("[data-equipment-edit]"))
      b.onclick = () => edit(rows[+b.dataset.equipmentEdit]);
    for (const b of box.querySelectorAll("[data-equipment-history]"))
      b.onclick = async () => {
        try {
          const row = rows[+b.dataset.equipmentHistory];
          const record = await api("equipment_history", { id: row.id });
          const history = record.items
            .slice()
            .sort((a, b) => b.revision - a.revision);
          const labels = {
            technology: "Technologie",
            transport: "Transport",
            host: "Hôte",
            port: "Port",
            model: "Modèle",
            release: "Version",
            site: "Site",
            context: "Contexte",
            archived: "Archivage",
          };
          const format = (key, value) =>
            esc(
              key === "archived"
                ? value
                  ? "Archivé"
                  : "Actif"
                : key === "transport"
                  ? value.toUpperCase()
                  : value || "—",
            );
          const fields = [
            "technology",
            "transport",
            "host",
            "port",
            "model",
            "release",
            "site",
            "context",
            "archived",
          ];
          $("#equipment-form").innerHTML =
            `<section id="equipment-history"><h3>Historique · ${esc(row.id)}</h3>
             <details><summary>Collectes de configuration · ${record.collections.length} dernières traces</summary>
             <p>Pour cet identifiant, toutes révisions confondues. Les échecs de connexion ne figurent pas ici.</p>
             ${record.collections.map(c => {
               const outcome = {"collection-created":"Nouvelle proposition","collection-pending":"Proposition déjà en attente","collection-unchanged":"Aucun écart"}[c.action];
               const age = c.age_seconds === null || c.age_seconds < 0 ? "horloge à vérifier" : "il y a " + c.age_seconds + " s";
               return `<p>${esc(c.stamp)} UTC · ${esc(age)} · ${esc(outcome)}</p>`;
             }).join("") || "<p>Aucune comparaison enregistrée.</p>"}</details>${history
              .map((item, i) => {
                const prior = history[i + 1];
                const changed = prior
                  ? fields.filter((field) => item[field] !== prior[field])
                  : fields;
                return `<article data-revision="${item.revision}"><strong>Révision ${item.revision}</strong> · ${esc(item.changed_at)} · ${esc(item.changed_by)}<p>${prior ? "Champs modifiés" : "Création"} · ${changed.map((key) => `<br><b>${labels[key]}</b> · ${prior ? format(key, prior[key]) + " → " : ""}${format(key, item[key])}`).join("") || "Aucun changement"}</p></article>`;
              })
              .join("")}</section>`;
        } catch (e) {
          error(e);
        }
      };
    for (const b of box.querySelectorAll("[data-equipment-archive]"))
      b.onclick = async () => {
        try {
          const row = rows[+b.dataset.equipmentArchive];
          const saved = await api("save_equipment", {
            ...row,
            archived: !row.archived,
          });
          items = items.map((old) => (old.id === saved.id ? saved : old));
          await updateDashboard();
          show();
        } catch (e) {
          error(e);
        }
      };
  }
  function showDiagnostic(container, result) {
    const details = Array.isArray(result.details) ? result.details : [];
    const step=({network:"Réseau",dns:"DNS",tls:"TLS",http:"HTTP",validation:"Validation",internal:"Serveur",api:"API"})[result.stage] || result.stage;
    container.innerHTML = `<article class="device-diagnostic" data-status="${result.ok ? "success" : "error"}"><strong>${result.ok ? "Opération réussie" : "Opération impossible"}</strong>${result.stage ? `<p>Étape · ${esc(step)}</p>` : ""}<p>${esc(result.message || "Aucun détail communiqué.")}</p>${result.hint ? `<p>${esc(result.hint)}</p>` : ""}${details.map((detail) => `<p>${esc(detail)}</p>`).join("")}</article>`;
  }
  function loadingPanel() {
    const marker = document.createElement("p");
    marker.textContent = "Chargement de la fiche…";
    $("#equipment-form").replaceChildren(marker);
    return marker;
  }
  async function deviceAction(row, action) {
    const marker = loadingPanel();
    const saved = await api("device_schedule", { id: row.id });
    if (!marker.isConnected) return;
    if (row.revision !== saved.revision) throw Error("Fiche modifiée. Rouvrez les équipements.");
    const container = $("#equipment-form");
    const options =
      action === "device_test"
        ? {}
        : row.technology === "f5-bigip-ltm"
          ? row.context
            ? {
                chassis: state.topology.profiles[row.id]?.chassis || row.id,
                route_domain: Number(row.context),
                domains: { [row.context]: row.id },
              }
            : {}
          : row.technology === "fortinet-fortigate"
            ? { vdom: row.context || "root" }
            : row.technology === "palo-alto-panos"
              ? { vsys: row.context || "vsys1" }
              : {};
    const guidance =
      row.technology === "f5-bigip-ltm"
        ? "Un chemin complet par ligne. Le transit seul nécessite des Route Domains définis dans les options avancées."
        : row.technology === "fortinet-fortigate"
          ? "Le VDOM doit correspondre au contexte de la fiche."
          : row.technology === "palo-alto-panos"
            ? "Le VSYS doit correspondre au contexte de la fiche."
            : "Ajoutez les correspondances réseaux et services si votre configuration SNS le nécessite.";
    const origin =
      "https://" +
      (row.host.includes(":") ? "[" + row.host + "]" : row.host) +
      ":" +
      row.port;
    const title =
      action === "device_test" ? "Tester la connexion" : "Collecter maintenant";
    container.innerHTML = `<form id="equipment-device-action"><h3>${title} · ${esc(row.id)}</h3><p>Origine · <code>${esc(origin)}</code> · Révision ${esc(row.revision)} · Politique ${esc(state.current)}</p><p>${action === "device_collect" ? "La collecte prépare une proposition soumise au processus de validation." : "Le test vérifie l’accès sans modifier la politique."}</p>${saved.has_secret ? '<label><input name="use_saved" type="checkbox" checked> Utiliser les identifiants enregistrés</label>' : ''}<div class="equipment-fields">${row.technology === "stormshield-sns" ? '<label>Utilisateur<input name="username" maxlength="128" autocomplete="username"></label>' : '<input type="hidden" name="username" value="">'}<label>${row.technology === "stormshield-sns" ? "Mot de passe" : "Jeton API"}<input name="secret" type="password" maxlength="4096" autocomplete="new-password"></label></div>${action === "device_collect" && row.technology === "f5-bigip-ltm" ? '<label>Serveurs virtuels<textarea name="virtuals" rows="3" placeholder="/Common/web"></textarea></label>' : ""}<details ${action === "device_test" ? "hidden" : ""}><summary>Options avancées</summary><label>Paramètres JSON<textarea name="options" rows="5" spellcheck="false"></textarea></label></details>${action === "device_collect" ? `<p>${esc(guidance)}</p>` : ""}<p>Le secret est utilisé pour cette opération.</p><div id="equipment-device-result" aria-live="polite"></div><div class="actions"><button type="button" id="equipment-device-cancel">Fermer</button><button type="submit" class="primary">${title}</button></div></form>`;
    const form = $("#equipment-device-action");
    const useSaved = form.elements.use_saved;
    function updateSecretMode() {
      const usingSaved = !!useSaved?.checked;
      form.elements.secret.required = !usingSaved;
      form.elements.secret.disabled = usingSaved;
      if (row.technology === "stormshield-sns") {
        form.elements.username.required = !usingSaved;
        form.elements.username.disabled = usingSaved;
      }
    }
    if (useSaved) useSaved.onchange = updateSecretMode;
    updateSecretMode();
    form.elements.options.value = JSON.stringify(options, null, 2);
    if (form.elements.virtuals)
      form.elements.virtuals.value = (state.topology.virtuals || [])
        .filter((v) => v.device === row.id && v.id.startsWith("/"))
        .map((v) => v.id)
        .join("\n");
    const resultBox = form.querySelector("#equipment-device-result");
    $("#equipment-device-cancel").onclick = () => (container.innerHTML = "");
    form.scrollIntoView({ block: "nearest" });
    form.onsubmit = async (event) => {
      event.preventDefault();
      let parsed;
      try {
        parsed = JSON.parse(form.elements.options.value);
        if (!parsed || Array.isArray(parsed) || typeof parsed !== "object")
          throw Error();
      } catch {
        showDiagnostic(resultBox, {
          ok: false,
          message: "Les options doivent former un objet JSON valide.",
        });
        return;
      }
      if (form.elements.virtuals)
        parsed.virtuals = form.elements.virtuals.value
          .split("\n")
          .map((v) => v.trim())
          .filter(Boolean);
      resultBox.textContent = "Lecture en cours…";
      const button = form.querySelector('[type="submit"]');
      const secret = form.elements.secret.value;
      const sanitize = (text) =>
        secret ? String(text || "").split(secret).join("[masqué]") : String(text || "");
      button.disabled = true;
      try {
        const result = await api(action, {
          id: row.id,
          revision: row.revision,
          base: state.current,
          origin,
          username: form.elements.username.value,
          secret: useSaved?.checked ? "" : form.elements.secret.value,
          use_saved: !!useSaved?.checked,
          generation: saved.generation,
          options: parsed,
        });
        if (!form.isConnected) return;
        showDiagnostic(resultBox, {
          ...result,
          stage: sanitize(result.stage),
          message: sanitize(result.message),
          hint: sanitize(result.hint),
          details: (Array.isArray(result.details) ? result.details : []).map(
            sanitize,
          ),
        });
      } catch (e) {
        showDiagnostic(resultBox, {
          ok: false,
          message: sanitize(e.message),
        });
      } finally {
        form.elements.secret.value = "";
        button.disabled = false;
      }
    };
  }
  async function scheduleConfig(row) {
    const marker = loadingPanel();
    const settings = await api("device_schedule", { id: row.id });
    if (!marker.isConnected) return;
    if (row.revision !== settings.revision) throw Error("Fiche modifiée. Rouvrez les équipements.");
    const container = $("#equipment-form");
    const routeHint = {
      "f5-bigip-ltm": "Les passerelles doivent être associées à des équipements ClairFlux. Le pilote lit les routes statiques BIG-IP.",
      "fortinet-fortigate": "Indiquez les familles et les correspondances de passerelles pour le VDOM choisi.",
      "palo-alto-panos": "Indiquez le routeur virtuel et les correspondances de passerelles.",
      "stormshield-sns": "Choisissez une famille IPv4 ou IPv6 et renseignez les correspondances de passerelles.",
    }[row.technology];
    const context = row.context;
    const defaultOptions = {
      "f5-bigip-ltm": {config: {virtuals:(state.topology.virtuals||[]).filter(v=>v.device===row.id && v.id.startsWith("/")).map(v=>v.id)}, routes: {gateways:{}}},
      "fortinet-fortigate": {config: {vdom:context || "root"}, routes: {vdom:context || "root", families:[4,6], gateways:{}}},
      "palo-alto-panos": {config: {vsys:context || "vsys1"}, routes: {virtual_router:"default", gateways:{}}},
      "stormshield-sns": {config: {}, routes: {family:"ipv4", gateways:{}}},
    }[row.technology];
    if(row.technology === "f5-bigip-ltm" && context && /^\d+$/.test(context)) {
      const domains={chassis:state.topology.profiles[row.id]?.chassis || row.id, route_domain:Number(context), domains:{[context]:row.id}};
      Object.assign(defaultOptions.config,domains);
      Object.assign(defaultOptions.routes,domains);
    }
    const localDate = (stamp) => new Date(stamp).toLocaleString("fr-FR", {
      dateStyle: "short", timeStyle: "medium",
    });
    const schedule = (scope, title) => {
      const task = settings[scope];
      return `<fieldset data-schedule-scope="${scope}"><legend>${esc(title)}</legend>
        <p>État · ${esc(task.status || "Désactivée")}</p>
        <p>Dernière tentative · ${task.last_run ? esc(localDate(task.last_run)) : "Aucune"}<br>Prochaine tentative · ${task.next_run ? esc(localDate(task.next_run)) : "Non planifiée"}</p>
        <label><input type="checkbox" name="${scope}_enabled" ${task.enabled ? "checked" : ""}> Activer cette collecte</label>
        <label>Intervalle en minutes<input type="number" name="${scope}_minutes" min="5" max="10080" required value="${Number(task.minutes) || 60}"></label>
        ${scope === "config" && row.technology === "f5-bigip-ltm" ? '<label>Serveurs virtuels · un chemin par ligne<textarea name="vip_list" rows="2" placeholder="/Common/web"></textarea></label>' : ""}
        ${scope === "routes" ? '<label>Passerelles · une association par ligne<textarea name="gateway_list" rows="3" placeholder="192.0.2.1 = R1"></textarea></label>' : ""}
        ${scope === "routes" && row.technology === "palo-alto-panos" ? '<label>Routeur virtuel<input name="router" autocomplete="off"></label>' : ""}
        ${scope === "routes" && row.technology === "fortinet-fortigate" ? '<label>Familles<select name="families"><option value="4,6">IPv4 et IPv6</option><option value="4">IPv4</option><option value="6">IPv6</option></select></label>' : ""}
        ${row.technology === "stormshield-sns" ? `<label>Famille<select name="${scope}_family"><option value="ipv4">IPv4</option><option value="ipv6">IPv6</option></select></label>` : ""}
        <details><summary>Options avancées</summary><label>Paramètres complémentaires JSON<textarea name="${scope}_options" rows="4" spellcheck="false"></textarea></label></details>
        ${scope === "routes" ? `<p>${esc(routeHint)}</p>` : ""}</fieldset>`;
    };
    container.innerHTML = `<form id="equipment-schedule"><h3>Identifiants et planification · ${esc(row.id)}</h3>
      <p>Origine HTTPS · <code>${esc(settings.origin)}</code> · Révision ${esc(settings.revision)}</p>
      <p>${settings.has_secret ? "Identifiants enregistrés. Laissez les champs vides pour les conserver." : "Aucun secret enregistré pour cette fiche."}</p>
      <div class="equipment-fields">${row.technology === "stormshield-sns" ? '<label>Utilisateur<input name="username" maxlength="128" autocomplete="username"></label>' : '<input type="hidden" name="username" value="">'}
      <label>${row.technology === "stormshield-sns" ? "Mot de passe" : "Jeton API"}<input name="secret" type="password" maxlength="4096" autocomplete="new-password"></label></div>
      <label><input type="checkbox" name="clear"> Effacer les identifiants enregistrés</label>
      <p>Les propositions créées par les collectes doivent être examinées avant validation. Les intervalles vont de 5 à 10 080 minutes. La première lecture démarre après enregistrement. Horaires locaux du navigateur. Effacer les identifiants désactive les deux collectes.</p>
      ${schedule("config", "Configuration")}${schedule("routes", "Routage")}
      <div id="equipment-schedule-result" aria-live="polite"></div>
      <div class="actions"><button type="button" id="equipment-schedule-cancel">Fermer</button><button type="button" id="equipment-schedule-refresh">Actualiser</button><button type="submit" class="primary">Enregistrer</button></div></form>`;
    const form = $("#equipment-schedule");
    form.scrollIntoView({block:"start"});
    const optionsFor = (scope) => Object.keys(settings[scope].options || {}).length ? settings[scope].options : defaultOptions[scope];
    const fields = form.elements;
    const cfg = {...optionsFor("config")}, rt = {...optionsFor("routes")};
    if(fields.vip_list){
      fields.vip_list.value = (cfg.virtuals||[]).join("\n");
      delete cfg.virtuals;
    }
    fields.gateway_list.value = Object.entries(rt.gateways||{}).map(([ip,name])=>ip+" = "+name).join("\n");
    delete rt.gateways;
    if(fields.router){
      fields.router.value = rt.virtual_router||"default";
      delete rt.virtual_router;
    }
    if(fields.families){
      fields.families.value = [...(rt.families||[4])].sort().join(",");
      delete rt.families;
    }
    if(fields.config_family){
      fields.config_family.value = cfg.family||"ipv4";
      fields.routes_family.value = rt.family||"ipv4";
      delete cfg.family;
      delete rt.family;
    }
    fields.config_options.value = JSON.stringify(cfg,null,2);
    fields.routes_options.value = JSON.stringify(rt,null,2);
    const lines = (input)=>input.value.split("\n").map(v=>v.trim()).filter(Boolean);
    const message = form.querySelector("#equipment-schedule-result");
    form.elements.clear.onchange = () => {
      if (form.elements.clear.checked) {
        form.elements.config_enabled.checked = false;
        form.elements.routes_enabled.checked = false;
      }
    };
    $("#equipment-schedule-cancel").onclick = () => (container.innerHTML = "");
    $("#equipment-schedule-refresh").onclick = () => scheduleConfig(row).catch(error);
    form.onsubmit = async (event) => {
      event.preventDefault();
      let config, routes;
      try {
        config = !fields.config_enabled.checked ? {} : JSON.parse(form.elements.config_options.value);
        routes = !fields.routes_enabled.checked ? {} : JSON.parse(form.elements.routes_options.value);
        if (!config || Array.isArray(config) || typeof config !== "object" || !routes || Array.isArray(routes) || typeof routes !== "object") throw Error();
      } catch {
        showDiagnostic(message, {ok:false, message:"Les options de chaque collecte doivent former un objet JSON valide."});
        return;
      }
      if(fields.vip_list) config.virtuals = lines(fields.vip_list);
      if(fields.router) routes.virtual_router = fields.router.value.trim();
      if(fields.families) routes.families = fields.families.value.split(",").map(Number);
      if(fields.config_family){
        config.family=fields.config_family.value;
        routes.family=fields.routes_family.value;
      }
      routes.gateways=Object.create(null);
      if(fields.routes_enabled.checked){
        for(const entry of lines(fields.gateway_list)){
          const separator=entry.indexOf("=");
          const ip=entry.slice(0,separator).trim(), target=entry.slice(separator+1).trim();
          if(separator<=0 || !target || Object.hasOwn(routes.gateways,ip)){
            showDiagnostic(message,{ok:false,message:"Passerelle invalide ou dupliquée. Utilisez une ligne par adresse, par exemple 192.0.2.1 = R1."});
            return;
          }
          routes.gateways[ip]=target;
        }
      }
      if (form.elements.clear.checked && (form.elements.config_enabled.checked || form.elements.routes_enabled.checked)) {
        showDiagnostic(message, {ok:false, message:"Décochez les deux collectes avant d’effacer les identifiants."});
        return;
      }
      if (form.elements.clear.checked && (form.elements.secret.value || form.elements.username.value)) {
        showDiagnostic(message, {ok:false, message:"Décochez l’effacement ou videz les champs d’identifiants."});
        return;
      }
      const button = form.querySelector('[type="submit"]');
      button.disabled = true;
      try {
        await api("save_device_schedule", {
          id: row.id, revision: settings.revision, generation: settings.generation,
          origin: settings.origin, username: form.elements.username.value,
          secret: form.elements.secret.value, clear: form.elements.clear.checked,
          config: {enabled: form.elements.config_enabled.checked, minutes:Number(form.elements.config_minutes.value), options:config},
          routes: {enabled: form.elements.routes_enabled.checked, minutes:Number(form.elements.routes_minutes.value), options:routes},
        });
        if (form.isConnected) await scheduleConfig(row);
      } catch (e) {
        showDiagnostic(message, {ok:false,message:e.message});
      } finally {
        form.elements.secret.value = "";
        button.disabled = false;
      }
    };
    form.scrollIntoView({block:"nearest"});
  }
  async function tlsConfig(row) {
    const marker = loadingPanel();
    const config = await api("tls_config", { id: row.id });
    if (!marker.isConnected) return;
    if (row.revision !== config.revision)
      throw Error("Fiche modifiée. Rouvrez les équipements.");
    const container = $("#equipment-form");
    container.innerHTML = `<form id="equipment-tls-config"><h3>Collecte des alertes TLS · ${esc(row.id)}</h3>
      <p>Dernière tentative · ${esc(config.last_run || "Aucune")}</p>
      <p>Dernière lecture réussie · ${esc(config.last_success || "Aucune pour ce réglage")}${config.last_success ? ` · ${config.success_age_seconds === null ? "horloge à vérifier" : `il y a ${esc(config.success_age_seconds)} s`} · lignes retenues : ${esc(config.success_lines)}` : ""}</p>
      <p>Origine · <code>${esc(config.origin)}</code></p><p>État · ${esc(config.status || "Inconnu")} · Politique ${esc(config.base)} · Fiche ${esc(config.revision)}</p>
      <label><input type="checkbox" name="enabled" ${config.enabled ? "checked" : ""}> Activer la collecte automatique</label>
      <div class="equipment-fields">
      <label>Source<select name="mode"><option value="api" ${config.mode === "api" ? "selected" : ""}>API iControl REST</option><option value="syslog" ${config.mode === "syslog" ? "selected" : ""}>Journal syslog dédié</option></select></label>
      <label>Nom du BIG-IP dans le journal<input name="hostname" required maxlength="253" autocomplete="off" value="${esc(config.hostname || "")}"></label>
      <label>Fuseau horaire du journal<input name="timezone" required maxlength="128" autocomplete="off" value="${esc(config.timezone || "UTC")}" placeholder="UTC ou Europe/Paris"></label>
      <label>Intervalle en secondes<input name="interval" type="number" min="5" max="3600" required value="${Number(config.interval) || 5}"></label>
      <label id="tls-token-label">Jeton API<input name="token" type="password" autocomplete="new-password" maxlength="4096" placeholder="${config.has_token ? "Laisser vide pour conserver le jeton" : "Jeton de lecture"}"></label>
      </div><p id="tls-file-label">Fichier syslog · <code>${esc(config.filename || "Indisponible")}</code></p>
      <p>Désactiver la collecte ou choisir syslog supprime le jeton enregistré. Une lecture réussie ne garantit pas la réception de tous les événements.</p>
      <div id="equipment-tls-result" aria-live="polite"></div><div class="actions"><button type="button" id="equipment-tls-cancel">Fermer</button><button type="button" id="equipment-tls-refresh">Actualiser</button><button type="button" id="equipment-tls-test">Tester la connexion</button><button type="button" id="equipment-tls-now">Collecter maintenant</button><button class="primary" type="submit">Enregistrer la collecte</button></div></form>`;
    const form = $("#equipment-tls-config");
    const showMode = () => {
      form.elements.token.required =
        form.elements.enabled.checked &&
        form.elements.mode.value === "api" &&
        !config.has_token;
      $("#tls-token-label").hidden = form.elements.mode.value !== "api";
      $("#tls-file-label").hidden = form.elements.mode.value !== "syslog";
      form.elements.hostname.required = form.elements.enabled.checked;
    };
    form.elements.enabled.onchange = showMode;
    form.dataset.saved = String(config.enabled);
    form.scrollIntoView({ block: "nearest" });
    form.elements.mode.onchange = showMode;
    showMode();
    $("#equipment-tls-cancel").onclick = () => (container.innerHTML = "");
    $("#equipment-tls-refresh").onclick = () => tlsConfig(row).catch(error);
    const tlsResult = form.querySelector("#equipment-tls-result");
    if(!config.enabled) tlsResult.textContent="Activez et enregistrez la collecte pour tester cette source.";
    let dirty = false;
    form.addEventListener("input", () => {
      dirty = true;
      $("#equipment-tls-test").disabled = true;
      $("#equipment-tls-now").disabled = true;
      tlsResult.textContent =
        "Enregistrez les modifications avant le test ou la collecte.";
    });
    for (const [id, route] of [
      ["equipment-tls-test", "tls_test"],
      ["equipment-tls-now", "tls_now"],
    ]) {
      const button = $("#" + id);
      button.disabled = !config.enabled;
      button.onclick = async () => {
        button.disabled = true;
        try {
          tlsResult.textContent = "Lecture en cours…";
          const result = await api(route, {
            id: row.id,
            revision: config.revision,
            base: config.base,
            generation: config.generation,
          });
          showDiagnostic(tlsResult, result);
        } catch (e) {
          showDiagnostic(tlsResult, {
            ok: false,
            message: e.message,
          });
        } finally {
          button.disabled = dirty;
        }
      };
    }
    form.onsubmit = async (event) => {
      event.preventDefault();
      const button = form.querySelector('[type="submit"]');
      button.disabled = true;
      try {
        await api("save_tls_config", {
          id: row.id,
          revision: config.revision,
          base: config.base,
          generation: config.generation,
          enabled: form.elements.enabled.checked,
          hostname: form.elements.hostname.value.trim(),
          timezone: form.elements.timezone.value.trim(),
          interval: Number(form.elements.interval.value),
          mode: form.elements.mode.value,
          token:
            form.elements.mode.value === "api" ? form.elements.token.value : "",
        });
        await tlsConfig(row);
      } catch (err) {
        error(err);
      } finally {
        button.disabled = false;
      }
    };
  }
  function edit(row = null) {
    const value = row || {
      id: "",
      technology: catalog[0]?.id || "",
      transport: "api",
      host: "",
      port: 443,
      model: "",
      release: "",
      site: "",
      context: "",
      archived: false,
      revision: 0,
    };
    $("#equipment-form").innerHTML =
      `<form id="equipment-editor"><h3>${row ? "Modifier" : "Ajouter"} un équipement</h3><div class="equipment-fields"><label>Identifiant<input name="id" required value="${esc(value.id)}" ${row ? "readonly" : ""}></label><label>Technologie<select name="technology" required>${catalog.map((item) => `<option value="${esc(item.id)}" ${item.id === value.technology ? "selected" : ""}>${esc(item.vendor + " · " + item.product)}</option>`).join("")}</select></label><label>Transport<select name="transport"><option value="api" ${value.transport === "api" ? "selected" : ""}>API</option><option value="ssh" ${value.transport === "ssh" ? "selected" : ""}>SSH</option></select></label><label>Hôte<input name="host" required value="${esc(value.host)}"></label><label>Port<input type="number" name="port" min="1" max="65535" required value="${value.port}"></label>${[
        ["model", "Modèle"],
        ["release", "Version"],
        ["site", "Site"],
        ["context", "Contexte"],
      ]
        .map(
          ([name, label]) =>
            `<label>${label}<input name="${name}" value="${esc(value[name])}"></label>`,
        )
        .join(
          "",
        )}</div><div class="actions"><button type="button" id="equipment-cancel">Annuler</button><button class="primary">Enregistrer</button></div></form>`;
    const form = $("#equipment-editor");
    form.insertAdjacentHTML("beforeend", '<p id="equipment-driver"></p>');
    const showDriver = () => {
      const supported = (
        data.drivers?.[form.elements.technology.value] || []
      ).includes(form.elements.transport.value);
      $("#equipment-driver").textContent = supported
        ? "Pilote de collecte disponible pour ce transport."
        : "Aucun pilote de collecte implémenté pour ce transport.";
    };
    form.elements.transport.onchange = () => {
      form.elements.port.value =
        form.elements.transport.value === "ssh" ? 22 : 443;
      showDriver();
    };
    form.elements.technology.onchange = showDriver;
    showDriver();
    $("#equipment-cancel").onclick = () =>
      ($("#equipment-form").innerHTML = "");
    form.onsubmit = async (e) => {
      e.preventDefault();
      try {
        const fields = Object.fromEntries(new FormData(form));
        const saved = await api("save_equipment", {
          ...fields,
          port: Number(fields.port),
          archived: value.archived,
          revision: value.revision,
        });
        items = [...items.filter((old) => old.id !== saved.id), saved];
        $("#equipment-form").innerHTML = "";
        await updateDashboard();
        show();
      } catch (err) {
        error(err);
      }
    };
  }
  $("#equipment-search").oninput = show;
  if (admin) $("#equipment-add").onclick = () => edit();
  show();
}

// Le graphe représente les routes, les politiques et les traductions connues.
function mapping() {
  const graph = state.graph || {};
  const nodes = graph.nodes || [],
    edges = graph.edges || [],
    warnings = graph.warnings || [];
  content.innerHTML = `<section id="map-shell">
<div id="map-query">
<form id="trace-form">
<div id="trace-context"><label>Départ<select name="device"><option value="">Automatique</option>${opts(devices)}</select></label><label><input id="multipath" name="multipath" type="checkbox">Tous les chemins</label><label><input id="roundtrip" name="roundtrip" type="checkbox">Calculer le retour</label><label>Nom TLS (SNI)<input name="tls_sni" maxlength="160" placeholder="app.exemple.fr" autocomplete="off"></label><input type="hidden" name="tls_event"><label id="return-start" hidden>Départ retour<select id="return-device" name="return_device"><option value="">Dernier saut aller</option>${opts(devices)}</select></label></div>
<div class="flow-band">
<label>IP source<input name="src" required value="10.10.1.5" autocomplete="off"></label>
<label>Port source<input name="src_port" type="number" min="1" max="65535" placeholder="Optionnel"></label>
<span class="flow-arrow" aria-hidden="true">→</span>
<label>IP cible<input name="dst" required value="10.20.0.10" autocomplete="off"></label>
<label>Port cible<input name="port" type="number" min="1" max="65535" required value="443"></label>
<label>Protocole<select name="proto"><option value="tcp">TCP</option><option value="udp">UDP</option></select></label>
<button class="primary">Tracer le chemin</button></div></form></div>
<div id="path-options" hidden></div><div id="return-options" hidden></div><div id="tls-panel" hidden></div><div id="map-stage"><div class="map-bar">
<div class="switcher"><button id="map-overview">Topologie</button><button id="map-path">Chemin</button></div>
<div class="map-top"><span id="map-summary"></span><label id="walk-toggle"><input type="checkbox" id="walk"> Étapes internes</label><div id="map-layers"><label><input type="checkbox" data-map-type="route" checked> Routes</label><label><input type="checkbox" data-map-type="nat"> NAT et VIP</label><label><input type="checkbox" data-map-type="policy"> Politiques</label></div>
<div id="path-tabs" class="switcher" hidden><button data-view="current" id="path-active">Active</button><button data-view="future" id="path-future">Demande</button></div></div>
<div class="lookup"><input type="search" id="map-search" aria-label="Rechercher sur la carte" placeholder="Rechercher sur la carte…"><output id="map-count"></output></div>
<button id="map-expand" aria-label="Agrandir ou réduire la carte" title="Agrandir"><svg width="17" height="17" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2"><path d="M2 7V2h5m6 0h5v5m0 6v5h-5m-6 0H2v-5"/></svg></button></div>
<div class="map-plane">
<svg id="map-canvas" tabindex="0" role="group" aria-label="Carte interactive du réseau"><g id="map-view"></g></svg>
<div id="map-inspect" hidden></div>
<div class="map-controls"><button id="map-zoom-out" aria-label="Zoom arrière">−</button><span id="map-percent"></span><button id="map-zoom-in" aria-label="Zoom avant">+</button><button id="map-fit">Recentrer</button></div>
</div><div class="map-bottom"><span id="map-selection" aria-live="polite"></span><button id="map-export" class="link">${icon(9)} Exporter le chemin</button></div></div>
</section>
<section id="map-detail" hidden><details><summary>Détails du chemin et des traductions</summary><div id="trace-result"></div></details></section>
<section><div class="line"><h2>Inventaire réseau</h2>${canPropose() ? '<button id="edit-topology">Proposer une topologie</button>' : ""}</div>
<button id="save-topo" class="link">Exporter la topologie JSON</button>
  <details class="section-copy"><summary>Consulter les équipements et les liaisons</summary>${table(
    ["Élément", "Type", "Technologie et version", "Règles"],
    nodes.map((n) => [
      esc(n.label || n.id),
      esc(kinds[n.kind] || n.type),
      esc(
        n.type === "device"
          ? [
              state.topology.profiles[n.label]?.technology,
              ...contextProfile(state.topology.profiles[n.label] || {}),
              state.topology.profiles[n.label]?.model,
              state.topology.profiles[n.label]?.version,
            ]
              .filter(Boolean)
              .join(" · ")
          : "",
      ),
      esc(n.rule_count ?? "—"),
    ]),
  )}
  ${table(
    ["Source", "Destination", "Type", "Détail"],
    edges.map((e) => [
      esc(e.source),
      esc(e.target),
      esc(e.type),
      esc(
        [e.label, e.context_link, e.source_zone, e.target_zone]
          .filter(Boolean)
          .join(" · ") || "—",
      ),
    ]),
  )}
  </details>${warnings.length ? `<div class="section-copy"><h2>Points à vérifier</h2>${warnings.map((w) => `<p>${esc(w.device || "")} · ${esc(w.message)}</p>`).join("")}</div>` : ""}</section>
`;
  const formTrace = $("#trace-form"),
    f = formTrace.elements;
  if (!state.demo && !window.preview) {
    formTrace
      .querySelector("#trace-context")
      .insertAdjacentHTML(
        "beforeend",
        '<button type="button" id="equipment-open">Équipements</button><button type="button" id="tls-events-open">Alertes TLS</button>',
      );
    $("#equipment-open").onclick = () => equipmentRegistry().catch(error);
    $("#tls-events-open").onclick = async () => {
      try {
        const { items, collectors } = await api("tls_events", {
          base: state.current,
        });
        modal(
          "Alertes TLS",
          `<p>Les 100 derniers échecs des cinq dernières minutes. Sélectionnez une alerte attribuée pour tracer son flux.</p><p>${collectors.length ? collectors.map((c) => esc(c.device) + " · dernière lecture réussie " + esc(c.at) + " · " + esc(c.lines) + " ligne(s) sélectionnée(s)").join("<br>") : "Aucune collecte enregistrée pour cette version."}</p><div class="tls-event-list">${items.length ? items.map((item, i) => `<article data-tls-observation="${i}"><b>${esc(item.device)} · ${esc(item.side === "client" ? "Client → VIP" : item.side === "server" ? "BIG-IP → serveur" : "Observation non attribuée")}</b><p>${esc(item.observed_at)} · ${esc(item.reason || item.code || "Cause indéterminée")}</p><p>${esc(item.reference)} · ${esc(item.src)}:${esc(item.src_port)} → ${esc(item.dst)}:${esc(item.port)}</p>${item.side && !item.ambiguous && /^[a-f0-9]{64}$/i.test(item.reference) ? `<button type="button" data-tls-trace="${i}">Tracer ce flux</button>` : "<p>Observation non attribuée</p>"}</article>`).join("") : "<p>Aucune alerte TLS relevée.</p>"}</div>`,
        );
        for (const button of box.querySelectorAll("[data-tls-trace]"))
          button.onclick = () => {
            const item = items[Number(button.dataset.tlsTrace)];
            if (
              ![...f.device.options].some(
                (option) => option.value === item.device,
              )
            )
              f.device.add(new Option(item.device, item.device));
            f.device.value = item.device;
            f.src.value = item.src;
            f.src_port.value = item.src_port;
            f.dst.value = item.dst;
            f.port.value = item.port;
            f.proto.value = "tcp";
            f.multipath.checked = true;
            f.roundtrip.checked = false;
            showReturnStart();
            f.tls_sni.value = "";
            if (f.candidate) f.candidate.value = "";
            f.tls_event.value = item.reference;
            box.close();
            formTrace.requestSubmit();
          };
      } catch (e) {
        error(e);
      }
    };
  }
  function showReturnStart() {
    $("#return-start").hidden = !f.roundtrip.checked || !!window.preview;
    if (!f.roundtrip.checked) f.return_device.value = "";
  }
  f.roundtrip.onchange = showReturnStart;
  if (!window.preview && pending.length)
    formTrace
      .querySelector("#trace-context")
      .insertAdjacentHTML(
        "beforeend",
        `<label>Comparer à une demande<select name="candidate"><option value="">Politique active</option>${pending.map((v) => `<option value="${v.id}">N° ${v.id} · ${esc(v.note)}</option>`).join("")}</select></label>`,
      );
  if (state.demo || window.preview) {
    const scenarios = window.preview?.scenarios || [
      ["Paris → Nantes · 2 pare-feu", "10.10.1.5", "10.20.0.10", ""],
      ["IPv6 · route BGP", "2001:db8:10::5", "2001:db8:20::10", ""],
      ["CGNAT · liaison connue", "100.64.1.5", "192.0.2.10", "41234"],
      ["CGNAT · port inconnu", "100.64.1.5", "192.0.2.10", ""],
      ["Switch L3 → routeur → BIG-IP", "10.90.0.5", "192.0.2.200", ""],
      ["Transit inconnu", "10.90.0.5", "192.0.2.201", ""],
      ["Refus HTTPS explicite · Lyon", "10.50.7.7", "10.20.99.2", ""],
      ["FortiGate · Central NAT", "10.10.8.5", "198.51.100.40", ""],
      ["Inter-VDOM · LAN → DMZ", "198.18.1.5", "198.18.2.10", ""],
      ["Inter-VSYS · Web autorisé", "198.18.11.5", "198.18.12.10", ""],
      ["Inter-VSYS · Admin refusé", "198.18.11.5", "198.18.12.20", ""],
      ["BIG-IP · RD 10 → parent 0", "198.18.21.5", "198.18.23.10", ""],
      ["BIG-IP · RD 10 → 20 isolé", "198.18.21.5", "198.18.23.20", ""],
      ["ECMP IPv6 · Est et Ouest", "2001:db8:31::5", "2001:db8:32::10", ""],
      ["Retour · Asymétrique", "198.18.51.5", "198.18.52.10", "51000"],
      ["Retour · Symétrique", "198.18.51.150", "198.18.52.10", "51000"],
      ["ECMP · Allers et retours", "198.18.53.5", "198.18.54.10", "51000"],
      ["HA · Réplication fictive", "198.18.55.5", "198.18.56.10", "51000"],
      ["HA · Refus fictif", "198.18.55.6", "198.18.56.10", "51000"],
      ["TLS · Certificat serveur expiré", "10.90.0.5", "192.0.2.200", "51234"],
      ["TLS · Certificat VIP expiré", "10.90.0.5", "192.0.2.200", "51234"],
    ];
    $("#trace-context").insertAdjacentHTML(
      "afterbegin",
      `<label>${window.preview ? "Démo précalculée" : "Scénario fictif"}<select name="scenario">${opts(scenarios.map((x) => x[0]))}</select></label>`,
    );
    f.scenario.onchange = () => {
      const [, source, target, port] = scenarios[f.scenario.selectedIndex];
      if (
        f.scenario.value.startsWith("ECMP ") ||
        f.scenario.value.startsWith("HA ·")
      )
        f.multipath.checked = true;
      if (
        f.scenario.value.startsWith("Retour ·") ||
        f.scenario.value === "ECMP · Allers et retours" ||
        f.scenario.value.startsWith("HA ·")
      )
        f.roundtrip.checked = true;
      f.return_device.value = "";
      showReturnStart();
      f.src.value = source;
      f.dst.value = target;
      f.src_port.value = port;
      f.tls_sni.value = f.scenario.value.startsWith("TLS ·")
        ? f.scenario.value.includes("VIP")
          ? "vip.test"
          : "backend.test"
        : "";
      f.device.value = "";
      f.proto.value = "tcp";
      f.port.value = "443";
      $("#trace-result").replaceChildren();
    };
    const sample = new Map([
      ["#carte/vsys", "Inter-VSYS · Web autorisé"],
      ["#carte/vsys-refus", "Inter-VSYS · Admin refusé"],
      ["#carte/parent", "BIG-IP · RD 10 → parent 0"],
      ["#carte/isolation", "BIG-IP · RD 10 → 20 isolé"],
      ["#carte/ecmp", "ECMP IPv6 · Est et Ouest"],
      ["#carte/asymetrie", "Retour · Asymétrique"],
      ["#carte/symetrie", "Retour · Symétrique"],
      ["#carte/retours", "ECMP · Allers et retours"],
      ["#carte/ha", "HA · Réplication fictive"],
      ["#carte/ha-refus", "HA · Refus fictif"],
      ["#carte/tls", "TLS · Certificat serveur expiré"],
      ["#carte/tls-client", "TLS · Certificat VIP expiré"],
    ]).get(location.hash);
    if (sample && scenarios.some(([label]) => label === sample)) {
      f.scenario.value = sample;
      f.scenario.onchange();
      $("#walk").checked = true;
    }
    if (window.preview)
      for (const name of [
        "device",
        "src",
        "dst",
        "src_port",
        "proto",
        "port",
        "tls_sni",
      ])
        f[name].disabled = true;
  }
  $("#save-topo").onclick = () =>
    download(state.topology, "topologie-" + state.current);

  if ($("#edit-topology")) $("#edit-topology").onclick = topologyEditor;
  if (!devices.length) {
    $("#trace-form .flow-band button").disabled = true;
  }
  const address = (ip, port) =>
    (ip.includes(":") ? "[" + ip + "]" : ip) + (port ? ":" + port : "");
  const flow = (x) =>
    esc(
      address(x.src, x.src_port) +
        " → " +
        address(x.dst, x.port) +
        " · " +
        x.proto.toUpperCase(),
    );
  const renderPath = (r, isReturn = false) => {
    const steps = r.hops
      .map((hop, i) => {
        const rule = hop.policy,
          route = hop.route;
        const verdict = hop.context_link?.blocked
          ? chip("Isolation stricte", "high")
          : rule
            ? chip(
                rule.action === "allow" ? "Autorisé" : "Refusé",
                rule.action === "allow" ? "good" : "high",
              )
            : "";
        return `<article class="hop"><h3>${i + 1} · ${esc(hop.device)} · ${esc(kinds[hop.profile.kind])} ${verdict}</h3>
        ${hop.profile.technology ? "<p>" + esc([hop.profile.label || hop.profile.technology, hop.profile.model, hop.profile.version].filter(Boolean).join(" · ")) + "</p>" : ""}
        ${hop.profile.filter === "none" ? "<p>Transit déclaré sans filtrage</p>" : ""}
        <p>Entrée · <code>${flow(hop.input)}</code></p>
        ${
          hop.tls
            ? (hop.tls.event
                ? `<p class="tls-event" data-tls-event="${esc(hop.tls.event.ambiguous ? "ambiguous" : "matched")}">${esc(tlsEventText(hop.tls))}</p>`
                : "") +
              ["client", "server"]
                .map((side) => {
                  const t = hop.tls[side];
                  return `<p><b>${side === "client" ? "Client → VIP" : "BIG-IP → serveur"}</b> · ${esc(t.profile)} · ${esc(t.message)} ${esc(t.cert)} ${esc(t.expires_at)} ${esc(t.alert)} ${esc(tlsExpiryNotice(t))}</p>`;
                })
                .join("")
            : ""
        }
        <p>${isReturn ? "Retour · routage seul" : esc(walkProfile(hop))} ${esc(contextProfile(hop.profile).join(" · "))}</p>
        ${packetSteps(hop, true)
          .map(
            (step) =>
              `<p><b>${esc(step.title)}</b> ${step.lines.map(esc).join(" · ")}</p>`,
          )
          .join("")}
        ${rule?.id ? `<p>Identifiant local · ${esc(rule.id)}${rule.origin ? " · " + esc(rule.origin.vendor) : ""}</p>` : ""}
        ${route?.observed_at ? `<p>Route observée · ${esc(route.observed_at)}</p>` : ""}
        ${hop.candidates ? `<pre>${esc(JSON.stringify(hop.candidates, null, 2))}</pre>` : ""}
        <p>Dernier état · <code>${flow(hop.output)}</code></p>
        </article>`;
      })
      .join("");
    const blocked = r.hops.find((h) => h.tls?.blocked_at);
    return `<h2>${blocked ? "Échec TLS observé sur " + esc(blocked.device) : esc(r.message)}</h2><p>${isReturn ? "Retour simulé sans vérification de session ni de politique · " : ""}${blocked ? "Routage théorique après le refus" : esc(r.status)}</p>${steps}
    <details><summary>Détails du calcul et chemins possibles</summary><pre>${esc(JSON.stringify(r, null, 2))}</pre></details>`;
  };
  mountMap(formTrace, nodes, edges, renderPath);
}
function topologyEditor() {
  modal(
    "Proposer une topologie",
    `<form><p>Définissez les équipements, routes et translations NAT au format JSON.</p><label>Charger un fichier JSON<input id="topo-file" type="file" accept=".json"></label><label>Topologie<textarea name="text" rows="16" required spellcheck="false">${esc(JSON.stringify(state.topology || { devices: [], routes: [], nat: [] }, null, 2))}</textarea></label>${field("note", "Motif")}${ticketField()}<button class="primary">Préparer la comparaison</button></form>`,
  );
  const form = $("dialog form");
  const editor = form.elements.text;
  form.insertAdjacentHTML(
    "afterbegin",
    '<details><summary>Ajouter un équipement du catalogue</summary><label>Technologie<select id="catalog"></select></label><p id="versions"></p><label>Identifiant<input id="asset"></label><label>Modèle<input id="model"></label><label>Version installée<input id="release"></label><div id="context-fields"></div><button type="button" id="insert">Ajouter au JSON</button></details>',
  );
  fetch("/targets.json")
    .then((r) => r.json())
    .then((items) => {
      if (!form.isConnected) return;
      const select = $("#catalog");
      for (const item of items)
        select.add(new Option(item.vendor + " · " + item.product, item.id));
      select.onchange = () => {
        const id = select.value;
        const fields = {
          "palo-alto-panos":
            '<label>VSYS<input id="vsys"></label><label>Virtual Router<input id="virtual_router"></label><label>Zone d’entrée<input id="from_zone"></label><label>Zone de sortie<input id="to_zone"></label>',
          "f5-bigip-ltm":
            '<label>Route Domain<input id="route_domain" type="number" min="0" max="65534"></label><label>Identifiant du parent éventuel<input id="parent"></label><label><input id="strict_isolation" type="checkbox" checked> Isolation stricte</label>',
          "fortinet-fortigate": '<label>VDOM<input id="vdom"></label>',
        }[id];
        $("#context-fields").innerHTML = fields
          ? '<details><summary>Contexte logique facultatif</summary><label>Châssis<input id="chassis"></label>' +
            fields +
            "</details>"
          : "";
        $("#versions").textContent =
          "Versions visées, non qualifiées · " +
          items[select.selectedIndex].versions;
      };
      select.onchange();
      $("#insert").onclick = () => {
        try {
          const t = JSON.parse(editor.value),
            row = items[select.selectedIndex],
            name = $("#asset").value.trim();
          t.devices ??= [];
          t.profiles ??= {};
          if (
            !name ||
            t.devices.includes(name) ||
            Object.hasOwn(t.profiles, name)
          )
            throw Error("Identifiant vide ou déjà utilisé.");
          const profile = {
            technology: row.id,
            kind: row.kind,
            filter: "unknown",
            label: row.vendor + " · " + row.product,
          };
          const scope = {};
          for (const input of document.querySelectorAll(
            "#context-fields input:not([type=checkbox])",
          )) {
            if (input.value.trim()) scope[input.id] = input.value.trim();
          }
          if (Object.keys(scope).length) {
            if (!scope.chassis)
              throw Error("Renseignez le châssis du contexte.");
            if ($("#vsys")) {
              if (
                !scope.vsys ||
                !scope.virtual_router ||
                Boolean(scope.from_zone) !== Boolean(scope.to_zone)
              )
                throw Error(
                  "Indiquez le VSYS, le Virtual Router et, si nécessaire, les deux zones.",
                );
              profile.filter = "rules";
            } else if ($("#route_domain")) {
              if (!scope.route_domain || !$("#route_domain").checkValidity())
                throw Error("Route Domain attendu entre 0 et 65534.");
              scope.route_domain = Number(scope.route_domain);
              scope.strict_isolation = $("#strict_isolation").checked;
            } else if (!scope.vdom) throw Error("Renseignez le VDOM.");
            Object.assign(profile, scope);
          }
          if ($("#model").value.trim())
            profile.model = $("#model").value.trim();
          if ($("#release").value.trim())
            profile.version = $("#release").value.trim();
          t.devices.push(name);
          t.profiles = { ...t.profiles, [name]: profile };
          editor.value = JSON.stringify(t, null, 2);
          editor.focus();
        } catch (e) {
          error(e);
        }
      };
      if (!state.demo && !window.preview)
        api("equipment", {})
          .then(({ items: equipment }) => {
            if (!form.isConnected) return;
            const active = equipment.filter(
              (item) =>
                !item.archived && items.some((t) => t.id === item.technology),
            );
            form.insertAdjacentHTML(
              "afterbegin",
              `<label>Préremplir depuis le registre<select id="equipment-prefill"><option value="">Sélectionner</option>${active.map((item, index) => `<option value="${index}">${esc(item.id)} · ${esc(item.host)}</option>`).join("")}</select></label>`,
            );
            $("#equipment-prefill").onchange = (event) => {
              if (event.target.value === "") return;
              const item = active[Number(event.target.value)];
              select.value = item.technology;
              select.onchange();
              $("#asset").value = item.id;
              $("#model").value = item.model;
              $("#release").value = item.release;
              const contextField = {
                "fortinet-fortigate": "vdom",
                "palo-alto-panos": "vsys",
                "f5-bigip-ltm": "route_domain",
              }[item.technology];
              if (contextField && item.context && $("#" + contextField)) {
                $("#" + contextField).value = item.context;
                $("#" + contextField).closest("details").open = true;
              }
              select.closest("details").open = true;
            };
          })
          .catch(error);
    })
    .catch(error);
  $("#topo-file").onchange = async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    if (file.size > 2000000) throw Error("Fichier trop volumineux.");
    $("dialog textarea").value = await file.text();
  };
  $("dialog form").onsubmit = (e) => {
    e.preventDefault();
    const { text, note, ticket, expires_on } = Object.fromEntries(new FormData(e.target));
    try {
      JSON.parse(text);
    } catch {
      error(Error("La topologie doit être un JSON valide."));
      return;
    }
    return propose({ kind: "topology", text, note, ticket, expires_on });
  };
}
function compliance() {
  const report = state.report;
  if (!report) {
    content.innerHTML =
      '<section><p class="section-copy">Aucun rapport disponible.</p></section>';
    return;
  }
  const summary = report.summary || {},
    counts = summary.severity_counts || {};
  content.innerHTML = `<section><div class="line"><h2>Rapport de conformité</h2><button id="report-download">Télécharger le rapport JSON</button></div><p class="section-copy">Version active n° ${esc(state.current)} · ${esc(report.status || "")}</p>
  <div class="section-copy"><p>${esc(report.disclaimer || "")}</p><p>${esc(summary.rule_count ?? 0)} règles · ${esc(summary.enabled_count ?? 0)} actives · ${esc(summary.findings_count ?? 0)} constats (élevés : ${esc(counts.high ?? 0)}, moyens : ${esc(counts.medium ?? 0)}, faibles : ${esc(counts.low ?? 0)})</p></div>
  ${table(
    ["Gravité", "Équipement / règle", "Constat", "Références"],
    (report.findings || []).map((f) => [
      chip(levels[f.severity] || f.severity, f.severity),
      esc(f.device + " / " + f.id),
      esc(f.message),
      (f.nist_refs || [])
        .map((ref) =>
          /^https:\/\//.test(ref.url || "")
            ? `<a href="${esc(ref.url)}" target="_blank" rel="noopener noreferrer">${esc(ref.control)} · ${esc(ref.title)}</a>`
            : esc(ref.control),
        )
        .join("<br>"),
    ]),
  )}</section>`;
  if (report.review)
    content.insertAdjacentHTML(
      "beforeend",
      `<section id="control-review"><div class="line"><h2>${esc(report.review.scope)}</h2></div><p class="section-copy">Sélection partielle. Aucun contrôle n’est déclaré satisfait. Un même constat peut contribuer à plusieurs revues.</p>${table(
        ["Contrôle", "Thème", "Éléments disponibles", "À vérifier"],
        report.review.controls.map((row) => [
          esc(row.control),
          esc(row.title),
          esc(row.evidence),
          esc(row.verify),
        ]),
      )}</section>`,
    );
  $("#report-download").onclick = () =>
    download(report, "clairflux-conformite-" + state.current);
}

document.onclick = (e) => {
  const b = e.target.closest("button");
  if (!b) return;
  const d = b.dataset;
  if (d.page) show(+d.page);
  if (d.device) {
    show(1);
    $("select").value = devices[+d.device];
    $(".filters").oninput();
  }
  if (d.review) review(+d.review);
  if (d.rule) {
    const r = state.rules[+d.rule];
    modal(
      r.device + " / " + ruleReference(r),
      `<p>${esc(r.src)} → ${esc(r.dst)} · ${esc(r.proto + ":" + r.port)}</p>
 <p>${r.action === "allow" ? "Autoriser" : "Refuser"} · ${r.enabled ? "Active" : "Désactivée"} · Journalisation ${r.log ? "active" : "inactive"}</p><p>Responsable · ${esc(r.owner || "Non renseigné")}</p>
 ${state.findings
   .filter((f) => f.id === r.id && f.device === r.device)
   .map(
     (f) =>
       "<p>" +
       chip(levels[f.severity], f.severity) +
       " " +
       esc(f.message) +
       "</p>",
   )
   .join("")}
 ${canPropose() ? `<form><label>Motif du changement<input name="note" required maxlength="180"></label>${ticketField()}<button>Proposer la ${r.enabled ? "désactivation" : "réactivation"}</button></form>` : ""}`,
    );
    if ($("dialog form"))
      $("dialog form").onsubmit = (e) => {
        e.preventDefault();
        return propose({
          kind: "json",
          editing: true,
          text: JSON.stringify(
            state.rules.map((x) =>
              x === r ? { ...x, enabled: !x.enabled } : x,
            ),
          ),
          note: e.target.elements.note.value,
          expires_on: e.target.elements.expires_on.value, ticket: e.target.elements.ticket.value,
        });
      };
  }
};
$("#import").prepend(
  Object.assign(document.createElement("span"), { innerHTML: icon(8) }),
);
$("#export").prepend(
  Object.assign(document.createElement("span"), { innerHTML: icon(9) }),
);
$("#import").onclick = importer;
$("#export").onclick = () =>
  download(state.rules, "clairflux-" + state.current);
window.onunhandledrejection = (e) => {
  e.preventDefault();
  error(e.reason);
};
$("#logout").onclick = async () => {
  await api("logout");
  await refresh(0);
};
refresh(/^#carte(?:\/|$)/.test(location.hash) ? 6 : 0);
