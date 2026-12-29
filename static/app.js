"use strict";
const $ = (s) => document.querySelector(s);
const esc = (v) =>
  String(v).replace(/[&<>"']/g, (c) => "&#" + c.charCodeAt(0) + ";");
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
    if (route === "trace") return sample.samples[body.scenario];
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
const canPropose = () => ["admin", "editor", "demo"].includes(state.role);
const canDecide = (v) =>
  state.role === "demo" ||
  (["admin", "reviewer"].includes(state.role) && v.author !== state.user);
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
  page = i;
  $("nav").innerHTML = names
    .map(
      (n, k) =>
        `<button data-page="${k}" class="${i === k ? "active" : ""}">${icon(k)}${n}</button>`,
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
function dashboard() {
  const f = state.findings,
    r = state.rules;
  const counts = Object.keys(levels).map(
    (l) => f.filter((x) => x.severity === l).length,
  );
  const pct = (n) => (100 * n) / (f.length || 1);
  const max = Math.max(
    1,
    ...devices.map((d) => r.filter((x) => x.device === d).length),
  );
  content.innerHTML = `<div class="metrics">${[
    [10, "Équipements", devices.length, 1],
    [1, "Règles actives", r.filter((x) => x.enabled).length, 1],
    [2, "Alertes", f.length, 2],
    [4, "En attente", pending.length, 4],
  ]
    .map(
      ([k, n, v, p]) =>
        `<button data-page="${p}"><span>${icon(k)}</span><div>${n}<strong>${v}</strong></div></button>`,
    )
    .join("")}</div>
 <div><button class="primary" data-page="6">Suivre un chemin IP →</button></div><div class="split"><section><div class="line"><h2>Gravité des alertes</h2></div>
 <div class="chart"><div class="ring" style="background:${f.length ? "conic-gradient(#e75c60 " + pct(counts[0]) + "%, #f2ad45 0 " + pct(counts[0] + counts[1]) + "%, #5291dc 0)" : "#eee"}"><div><strong>${f.length}</strong>alertes</div></div>
 <div class="legend">${Object.entries(levels)
   .map(([k, n], i) => `<div><i class="${k}"></i>${n}<b>${counts[i]}</b></div>`)
   .join("")}</div></div></section>
 <section><div class="line"><h2>Règles par équipement</h2>${btn(1, "Inventaire")}</div><div class="bars">${devices
   .map((d, i) => {
     const a = r.filter((x) => x.device === d);
     return `<button data-device="${i}">${esc(d)}<b>${a.length}</b><div><div style="width:${(100 * a.length) / max}%"></div></div></button>`;
   })
   .join("")}</div></section></div>
 <section><div class="line"><h2>Alertes prioritaires</h2>${btn(2, "Tout voir")}</div>${alerts(f.slice(0, 5))}</section>`;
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
        [...Object.values(x), titles[x.code]]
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
            esc(r.id),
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
 ${field("owner", "Responsable")}${field("note", "Motif")}<p>La règle sera active et journalisée dans la proposition.</p><button class="primary">Préparer la comparaison</button></form>`,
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
    const { pos, note, ...rule } = Object.fromEntries(new FormData(form));
    const rows = state.rules.slice();
    rows.splice(Number(pos), 0, { ...rule, enabled: true, log: true });
    return propose({
      kind: "json",
      editing: true,
      text: JSON.stringify(rows),
      note,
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
        ? " &nbsp; Règle " +
          esc(r.id) +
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
            esc(after.id || "Refus implicite")) +
        "</p>";
  };
}
function historyView(queue) {
  content.innerHTML = `<section><div class="line"><h2>${queue ? "Demandes en attente" : "Historique local"}</h2><button id="refresh">Actualiser</button></div>${table(
    ["N°", "Création (UTC)", "Auteur", "Motif", "Décision", "Décideur", ""],
    (queue ? pending : state.history).map((v) => [
      v.id,
      esc(v.created),
      esc(v.author || "—"),
      esc(v.note),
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
 <p>${r.diff.length} différences · ${r.findings.length} alertes dans la proposition · ${v.decided ? esc(v.decided) + " UTC" : ""}</p>
 <details><summary>Alertes de la version</summary>${r.findings.map((f) => `<p>${chip(levels[f.severity], f.severity)} ${esc(f.device + " / " + f.id + " · " + f.message)}</p>`).join("")}</details>
 ${r.diff.map((d) => `<details><summary>${d.before ? (d.after ? "Modification" : "Suppression") : "Ajout"} · ${esc(d.device + " / " + d.id)}</summary><pre>${esc(JSON.stringify({ avant: d.before, après: d.after }, null, 2))}</pre></details>`).join("")}
 ${r.topology !== undefined ? `<details><summary>Topologie avant / après</summary><pre>${esc(JSON.stringify({ avant: r.previous_topology, après: r.topology }, null, 2))}</pre></details>` : ""}
 ${r.report !== undefined ? `<details><summary>Rapport de conformité</summary><pre>${esc(JSON.stringify(r.report, null, 2))}</pre></details>` : ""}
 <div class="actions"><button id="save">Exporter</button>${v.status === "pending" && canDecide(v) ? '<button data-status="rejected">Refuser</button><button class="primary" data-status="accepted">Accepter localement</button>' : v.status !== "pending" && id !== state.current && canPropose() ? '<button id="restore">Proposer cette version</button>' : ""}</div>`,
  );
  $("#save").onclick = () => download(r.rules, "clairflux-" + id);
  if ($("#restore"))
    $("#restore").onclick = () =>
      propose({ kind: "restore", id, note: "Reprise de la version " + id });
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

// Le graphe représente les routes, les politiques et les traductions connues.
function mapping() {
  const graph = state.graph || {};
  const nodes = graph.nodes || [],
    edges = graph.edges || [],
    warnings = graph.warnings || [];
  content.innerHTML = `<section><div class="line"><h2>Cartographie réseau</h2>${canPropose() ? '<button id="edit-topology">Proposer une topologie</button>' : ""}</div>
  <p class="section-copy">Équipements, réseaux et liens issus de la politique et de la topologie active.</p>
  <button id="save-topo" class="link">Exporter la topologie JSON</button><div id="network-map"></div>
  <details class="section-copy"><summary>Consulter les équipements et les liaisons</summary>${table(
    ["Élément", "Type", "Technologie et version", "Règles"],
    nodes.map((n) => [
      esc(n.label || n.id),
      esc(kinds[n.kind] || n.type),
      esc(
        n.type === "device"
          ? [
              state.topology.profiles[n.label]?.technology,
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
      esc(e.label || "—"),
    ]),
  )}
  </details>${warnings.length ? `<div class="section-copy"><h2>Points à vérifier</h2>${warnings.map((w) => `<p>${esc(w.device || "")} · ${esc(w.message)}</p>`).join("")}</div>` : ""}</section>
  <section><div class="line"><h2>Suivre un chemin et ses NAT</h2></div><form id="trace-form"><label>Équipement de départ<select name="device"><option value="">Automatique · réseau du poste</option>${opts(devices)}</select></label><div class="pair">${field("src", "IP du poste source", "10.10.1.5")}${field("dst", "IP cible", "10.20.0.10")}<label>Protocole<select name="proto">${opts(["tcp", "udp"])}</select></label>${field("port", "Port cible", "443")}<label>Port source (optionnel)<input name="src_port" type="number" min="1" max="65535" placeholder="Pour PAT ou CGNAT"></label></div><button class="primary">Tracer le chemin</button><div id="trace-result" aria-live="polite"></div></form></section>`;
  content.prepend($("#trace-form").closest("section"));
  const formTrace = $("#trace-form"),
    f = formTrace.elements;
  if (!window.preview && pending.length)
    formTrace
      .querySelector("button")
      .insertAdjacentHTML(
        "beforebegin",
        `<label>Comparer à une demande<select name="candidate"><option value="">Politique active</option>${pending.map((v) => `<option value="${v.id}">N° ${v.id} · ${esc(v.note)}</option>`).join("")}</select></label>`,
      );
  if (state.demo || window.preview) {
    const scenarios = window.preview?.scenarios || [
      ["IPv4 · SNAT et DNAT", "10.10.1.5", "10.20.0.10", ""],
      ["IPv6 · route BGP", "2001:db8:10::5", "2001:db8:20::10", ""],
      ["CGNAT · liaison connue", "100.64.1.5", "192.0.2.10", "41234"],
      ["CGNAT · port inconnu", "100.64.1.5", "192.0.2.10", ""],
      ["Switch L3 → routeur → BIG-IP", "10.90.0.5", "192.0.2.200", ""],
      ["Transit inconnu", "10.90.0.5", "192.0.2.201", ""],
    ];
    formTrace.insertAdjacentHTML(
      "afterbegin",
      `<label>Scénario fictif ${window.preview ? "· résultat précalculé" : ""}<select name="scenario">${opts(scenarios.map((x) => x[0]))}</select></label>`,
    );
    f.scenario.onchange = () => {
      const [, source, target, port] = scenarios[f.scenario.selectedIndex];
      f.src.value = source;
      f.dst.value = target;
      f.src_port.value = port;
      f.device.value = "";
      f.proto.value = "tcp";
      f.port.value = "443";
      $("#trace-result").replaceChildren();
    };
    if (window.preview)
      for (const name of ["device", "src", "dst", "src_port", "proto", "port"])
        f[name].disabled = true;
  }
  $("#save-topo").onclick = () =>
    download(state.topology, "topologie-" + state.current);
  renderNetworkMap(nodes, edges);
  if ($("#edit-topology")) $("#edit-topology").onclick = topologyEditor;
  if (!devices.length) {
    $("#trace-form button").disabled = true;
    $("#trace-result").textContent =
      "Aucun équipement disponible. Importez une politique ou proposez une topologie.";
  }
  $("#trace-form").oninput = () => $("#trace-result").replaceChildren();
  $("#trace-form").onsubmit = async (e) => {
    e.preventDefault();
    const form = e.target,
      values = Object.fromEntries(new FormData(form));
    $("#trace-result").replaceChildren();
    const r = await api("trace", {
      ...values,
      candidate: null,
      base: state.current,
    });
    const future = values.candidate
      ? await api("trace", { ...values, base: state.current })
      : null;
    if (
      !form.isConnected ||
      JSON.stringify(values) !==
        JSON.stringify(Object.fromEntries(new FormData(form)))
    )
      return;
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
    const renderPath = (r) => {
      const steps = r.hops
        .map((hop, i) => {
          const rule = hop.policy,
            route = hop.route;
          const verdict = rule
            ? chip(
                rule.action === "allow" ? "Autorisé" : "Refusé",
                rule.action === "allow" ? "good" : "high",
              )
            : "";
          return `<article class="hop"><h3>${i + 1} · ${esc(hop.device)} · ${esc(kinds[hop.profile.kind])} ${verdict}</h3>
        ${hop.profile.technology ? "<p>" + esc([hop.profile.label || hop.profile.technology, hop.profile.model, hop.profile.version].filter(Boolean).join(" · ")) + "</p>" : ""}
        ${hop.profile.filter === "none" ? "<p>Transit déclaré sans filtrage</p>" : ""}
        ${hop.virtual ? `<p>VIP · ${esc(hop.virtual.vip)} → ${esc(hop.virtual.pool)} ${hop.virtual.member ? "→ " + esc(address(hop.virtual.member.ip, hop.virtual.member.port)) : ""}</p>` : ""}
        ${hop.candidates ? `<pre>${esc(JSON.stringify(hop.candidates, null, 2))}</pre>` : ""}
        <p>Entrée · <code>${flow(hop.input)}</code></p>
        ${rule ? `<p>Règle · ${esc(rule.id || "Refus implicite")}</p>` : ""}
        ${route ? `<p>Route · ${esc(route.protocol?.toUpperCase() || (route.next_hop ? "STATIQUE" : "CONNECTÉ"))} · ${esc(route.prefix)} → ${esc(route.next_hop || "réseau connecté")} ${esc(route.observed_at || "")}</p>` : ""}
        ${hop.nat.map((n) => `<p>${esc(n.type.toUpperCase())} · ${esc(n.id)} · <code>${flow(n.after)}</code></p>`).join("")}
        </article>`;
        })
        .join("");
      return `<h2>${esc(r.message)}</h2><p>Statut : ${esc(r.status)}</p>${steps}
    <details><summary>Détails du calcul et chemins possibles</summary><pre>${esc(JSON.stringify(r, null, 2))}</pre></details>`;
    };
    $("#trace-result").innerHTML = future
      ? "<h3>Version active</h3>" +
        renderPath(r) +
        "<h3>Proposition</h3>" +
        renderPath(future)
      : renderPath(r);
  };
}
// La carte borne son rendu ; les tableaux conservent l’inventaire complet.
function renderNetworkMap(allNodes, allEdges) {
  const host = $("#network-map");
  if (!allNodes.length) {
    host.innerHTML =
      '<p class="section-copy">Aucun élément à cartographier.</p>';
    return;
  }
  const nodes = allNodes.slice(0, 60);
  const positions = new Map();
  const devicesOnMap = nodes.filter((n) => n.type === "device");
  const networks = nodes.filter((n) => n.type !== "device");
  const height = Math.max(
    180,
    Math.max(devicesOnMap.length, networks.length) * 70 + 50,
  );
  devicesOnMap.forEach((n, i) =>
    positions.set(n.id, { x: 160, y: 45 + i * 70 }),
  );
  networks.forEach((n, i) => positions.set(n.id, { x: 640, y: 45 + i * 70 }));
  const eligible = allEdges.filter(
    (e) => positions.has(e.source) && positions.has(e.target),
  );
  const edges = eligible.slice(0, 160);
  host.innerHTML = `<div class="map-toolbar"><span>Afficher :</span><label><input type="checkbox" data-map-type="policy" checked> Politiques</label><label><input type="checkbox" data-map-type="route" checked> Routes</label><label><input type="checkbox" data-map-type="nat" checked> NAT et VIP</label><button id="map-reset" type="button">Tout afficher</button></div><p class="map-note">Sélectionnez un équipement pour isoler ses liens. ${allNodes.length > nodes.length || eligible.length > edges.length ? `Affichage limité à ${nodes.length} éléments et ${edges.length} liens. Les tableaux ci-dessous restent complets.` : ""}</p><div class="map-scroll"><svg class="network-map" viewBox="0 0 800 ${height}" role="group" aria-label="Carte des équipements et réseaux" style="min-height:${height}px"><g class="map-edges">${edges
    .map((e, i) => {
      const a = positions.get(e.source),
        b = positions.get(e.target),
        type = ["dnat", "snat", "cgnat", "vip", "pool"].includes(e.type)
          ? "nat"
          : e.type;
      const offset = ((i % 7) - 3) * 9;
      return `<path data-edge="${i}" data-type="${esc(type)}" class="edge edge-${esc(type)}" d="M ${a.x} ${a.y} Q ${(a.x + b.x) / 2} ${(a.y + b.y) / 2 + offset} ${b.x} ${b.y}" fill="none"><title>${esc(e.type + " : " + e.source + " → " + e.target + " " + (e.label || ""))}</title></path>`;
    })
    .join("")}</g>${nodes
    .map((n, i) => {
      const pos = positions.get(n.id);
      return `<g class="map-node ${n.type === "device" ? "device-node" : "network-node"}" data-node="${i}" ${n.type === "device" ? 'role="button" tabindex="0"' : ""} transform="translate(${pos.x} ${pos.y})"><rect x="-125" y="-22" width="250" height="44" rx="8"></rect><text text-anchor="middle" dominant-baseline="central">${esc(String(n.kind ? kinds[n.kind] + " · " + n.label : n.label || n.id).slice(0, 30))}</text><title>${esc(n.label || n.id)}</title></g>`;
    })
    .join(
      "",
    )}</svg></div><p id="map-selection" class="map-note" aria-live="polite">Tous les liens affichés.</p>`;
  let selected = null;
  const update = () => {
    const enabled = new Set(
      [...host.querySelectorAll("[data-map-type]:checked")].map(
        (x) => x.dataset.mapType,
      ),
    );
    host.querySelectorAll("[data-edge]").forEach((line) => {
      const e = edges[Number(line.dataset.edge)];
      line.classList.toggle(
        "map-muted",
        !enabled.has(line.dataset.type) ||
          (selected !== null && e.source !== selected && e.target !== selected),
      );
    });
    host
      .querySelectorAll("[data-node]")
      .forEach((el) =>
        el.classList.toggle(
          "selected",
          nodes[Number(el.dataset.node)].id === selected,
        ),
      );
    const n = nodes.find((x) => x.id === selected);
    $("#map-selection").textContent = n
      ? `Équipement sélectionné : ${n.label || n.id}. Ses liens sont mis en évidence.`
      : "Tous les liens affichés.";
  };
  host
    .querySelectorAll("[data-map-type]")
    .forEach((x) => (x.onchange = update));
  host.querySelectorAll(".device-node").forEach((el) => {
    const select = () => {
      const id = nodes[Number(el.dataset.node)].id;
      selected = selected === id ? null : id;
      update();
    };
    el.onclick = select;
    el.onkeydown = (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        select();
      }
    };
  });
  $("#map-reset").onclick = () => {
    selected = null;
    host.querySelectorAll("[data-map-type]").forEach((x) => (x.checked = true));
    update();
  };
}
function topologyEditor() {
  modal(
    "Proposer une topologie",
    `<form><p>Définissez les équipements, routes et translations NAT au format JSON.</p><label>Charger un fichier JSON<input id="topo-file" type="file" accept=".json"></label><label>Topologie<textarea name="text" rows="16" required spellcheck="false">${esc(JSON.stringify(state.topology || { devices: [], routes: [], nat: [] }, null, 2))}</textarea></label>${field("note", "Motif")}<button class="primary">Préparer la comparaison</button></form>`,
  );
  const form = $("dialog form");
  const editor = form.elements.text;
  form.insertAdjacentHTML(
    "afterbegin",
    '<details><summary>Ajouter un équipement du catalogue</summary><label>Technologie<select id="catalog"></select></label><p id="versions"></p><label>Identifiant<input id="asset"></label><label>Modèle<input id="model"></label><label>Version installée<input id="release"></label><button type="button" id="insert">Ajouter au JSON</button></details>',
  );
  fetch("/targets.json")
    .then((r) => r.json())
    .then((items) => {
      if (!form.isConnected) return;
      const select = $("#catalog");
      for (const item of items)
        select.add(new Option(item.vendor + " · " + item.product, item.id));
      select.onchange = () => {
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
    const { text, note } = Object.fromEntries(new FormData(e.target));
    try {
      JSON.parse(text);
    } catch {
      error(Error("La topologie doit être un JSON valide."));
      return;
    }
    return propose({ kind: "topology", text, note });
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
      r.device + " / " + r.id,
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
 ${canPropose() ? `<form><label>Motif du changement<input name="note" required maxlength="180"></label><button>Proposer la ${r.enabled ? "désactivation" : "réactivation"}</button></form>` : ""}`,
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
refresh();
