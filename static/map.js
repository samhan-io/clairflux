"use strict";
// La vue conserve le résultat brut de chaque version pour l'inspection et l'export.
function mountMap(form, nodes, edges, renderPath) {
  const canvas = $("#map-canvas"),
    viewport = $("#map-view"),
    info = $("#map-selection"),
    search = $("#map-search"),
    details = $("#trace-result"),
    tabs = $("#path-tabs");
  let model,
    draw,
    mode = "network",
    request = 0,
    pose = { x: 0, y: 0, k: 1 },
    drag,
    skipClick = false;
  const set = (sel, text) => ($(sel).textContent = text);
  const returnAnalysis = (key) => {
    const forward = model?.[key];
    return forward?.return_paths
      ? forward.return_paths.paths[model.returnSelected[key] || 0]
      : forward?.return_analysis;
  };
  const active = () =>
    mode === "network"
      ? null
      : model.direction === "return"
        ? returnAnalysis(mode)?.path
        : model[mode];
  const types = () =>
    new Set(
      [...document.querySelectorAll("[data-map-type]:checked")].map(
        (x) => x.dataset.mapType,
      ),
    );
  function apply() {
    viewport.setAttribute(
      "transform",
      `translate(${pose.x} ${pose.y}) scale(${pose.k})`,
    );
    set("#map-percent", Math.round(pose.k * 100) + " %");
  }
  function fit(whole = false) {
    const w = canvas.clientWidth,
      h = canvas.clientHeight;
    const top = 0;
    const scale = Math.min(w / draw.width, (h - top) / draw.height, 1.45);
    const k =
      whole || (active() && w >= draw.width * 0.84)
        ? scale
        : Math.max(scale, Math.min(w / 440, 0.84));
    pose = {
      x: Math.max(0, (w - k * draw.width) / 2),
      y: top + Math.max(0, (h - top - k * draw.height) / 2),
      k,
    };
    const r = active();
    const firstDifference =
      model?.direction === "return" && r
        ? returnAnalysis(mode)?.divergence
        : null;
    if (
      !whole &&
      r &&
      (r.status !== "delivered" || firstDifference != null) &&
      r.hops.length &&
      k * draw.width > w
    ) {
      const stop = viewport.querySelector(
        '[data-path-index="' + (firstDifference ?? r.hops.length - 1) + '"]',
      );
      const center = stop?.transform.baseVal.consolidate()?.matrix.e;
      if (Number.isFinite(center)) pose.x = w / 2 - k * center;
    }
    apply();
  }
  function zoom(mult, x = canvas.clientWidth / 2, y = canvas.clientHeight / 2) {
    const prev = pose.k;
    if (!prev) return;
    pose.k = Math.min(5, Math.max(Math.min(0.05, prev), prev * mult));
    pose.x = x - ((x - pose.x) * pose.k) / prev;
    pose.y = y - ((y - pose.y) * pose.k) / prev;
    apply();
  }
  const message = (r) =>
    r.hops.find((h) => h.tls?.blocked_at)?.tls.message || r.message;
  function status(r) {
    if (r.hops?.some((h) => h.tls?.blocked_at)) return "Échec TLS observé";
    if (r.hops?.some((h) => h.tls?.status === "risk")) return "Risque TLS";
    if (r.hops?.some((h) => h.tls?.event?.ambiguous)) return "TLS indéterminé";
    const known = {
      loop: "Boucle",
      no_route: "Route absente",
      no_member: "Pool indisponible",
    };
    if (Object.hasOwn(known, r.status)) return known[r.status];
    return r.status === "denied"
      ? "Bloqué"
      : r.status === "delivered"
        ? "Réseau atteint"
        : "Indéterminé";
  }
  const sessionLabel = (state) =>
    ({
      observed: "Session observée",
      blocked: "Refus journalisé",
      risk: "Risque de session",
      unknown: "Session inconnue",
    })[state] || "Session inconnue";
  function evidenceDetails(check) {
    function observation(label, item) {
      if (!item) return "";
      const state = {
        cluster_healthy: "opérationnel", cluster_degraded: "dégradé", cluster_down: "indisponible",
        config_synced: "synchronisée", config_diverged: "divergente",
        config_sync_disabled: "synchronisation désactivée", conflict: "relevés contradictoires",
      }[item.kind];
      return [label + " · " + (state || "inconnu"), item.peer, item.observed_at, item.ref].filter(Boolean).join(" · ");
    }
    const sync = {
      sync_up: "Synchro active",
      sync_down: "Synchro en panne",
      sync_disabled: "Synchro désactivée",
    }[check.sync];
    return [
      check.cluster && [check.cluster, check.mode].join(" · "),
      observation("Cluster", check.cluster_health),
      observation("Configuration", check.config_sync),
      check.kind === "replicated" && "Réplication depuis " + check.peer,
      sync && [sync, check.sync_peer, check.sync_at].join(" · "),
      check.ref,
      check.observed_at,
    ]
      .filter(Boolean)
      .map((value) => " · " + esc(value))
      .join("");
  }
  function showMap(view) {
    mode = view;
    const key = view === "network" ? model?.lastView : view;
    const returnSet = model?.[key]?.return_paths;
    const analysis = returnAnalysis(key);
    if (model?.direction === "return" && !analysis?.path)
      model.direction = "forward";
    const returnOptions = $("#return-options");
    returnOptions.hidden = !analysis && !returnSet;
    if (analysis) {
      const verdictLabel = {
        symmetric: "Symétrique",
        asymmetric: "Asymétrique",
        unknown: "Indéterminé",
      };
      const verdict = verdictLabel[analysis.verdict];
      const sequence = (devices) =>
        devices
          .map((device, i) =>
            i === analysis.divergence
              ? `<mark>${esc(device)}</mark>`
              : esc(device),
          )
          .join(" → ") || "—";
      returnOptions.dataset.verdict = analysis.verdict;
      const warning = returnSet?.truncated
        ? "Limite atteinte · exploration partielle"
        : returnSet && !returnSet.complete
          ? "Résultat incomplet"
          : "";
      const branches = returnSet
        ? `<div class="return-list"><div>Retours de l’aller ${model.selected[key] + 1}${warning ? `<small>${warning}</small>` : ""}</div>
            <div class="path-choices">${returnSet.paths
              .map(
                (item, i) =>
                  `<button type="button" data-return-branch="${i}" data-verdict="${esc(item.verdict)}" ${item.stateful ? `data-stateful="${esc(item.stateful.status)}"` : ""} aria-pressed="${i === model.returnSelected[key]}">
              <b>${i + 1} · ${verdictLabel[item.verdict]}</b> ${esc(item.observed.join(" → ") || "Aucun trajet calculable")}${item.stateful ? `<small>${esc(sessionLabel(item.stateful.status))}</small>` : ""}</button>`,
              )
              .join("")}</div></div>`
        : "";
      returnOptions.innerHTML = `${branches}<div class="return-heading"><strong>Retour · ${esc(verdict)}</strong>
        <div class="switcher"><button type="button" data-direction="forward" aria-pressed="${model.direction !== "return"}">Aller</button><button type="button" data-direction="return" aria-pressed="${model.direction === "return"}" ${analysis.path ? "" : "disabled"}>Retour</button></div></div>
        <div class="return-compare"><span>Aller inversé</span><b>${sequence(analysis.expected)}</b>
        <span>Retour calculé</span><b>${sequence(analysis.observed)}</b></div>
        <div class="return-note">${esc(analysis.message)}<br>Le trajet relève du routage. Les observations de session sont distinctes et ne prédisent pas le résultat d’un nouveau flux.</div>${analysis.stateful ? `<div class="session-diagnostic" data-stateful="${esc(analysis.stateful.status)}"><strong>${esc(sessionLabel(analysis.stateful.status))}</strong><p>${analysis.stateful.source === "demo" ? "Données fictives de démonstration" : "Relevé de session"} · ${esc(analysis.stateful.message)}</p>${(analysis.stateful.checks || []).map((check) => `<p data-session-device="${esc(check.device)}" data-stateful="${esc(check.status)}"><b>${esc(check.device)} · ${esc(sessionLabel(check.status))}</b> · ${esc(check.message)}${evidenceDetails(check)}</p>`).join("")}</div>` : ""}`;
      for (const button of returnOptions.querySelectorAll("[data-direction]"))
        button.onclick = () => {
          model.direction = button.dataset.direction;
          showMap(key);
        };
      for (const button of returnOptions.querySelectorAll(
        "[data-return-branch]",
      ))
        button.onclick = () => {
          model.returnSelected[key] = Number(button.dataset.returnBranch);
          model.direction = "return";
          showMap(key);
        };
    } else if (returnSet) {
      returnOptions.dataset.verdict = "unknown";
      returnOptions.innerHTML = `<p class="return-list">Aucun retour calculé${returnSet.truncated || !returnSet.complete ? " · Exploration incomplète" : ""}.</p>`;
    }
    const r = active(),
      network = !r;
    const tlsPanel = $("#tls-panel");
    const tlsHops = (r?.hops || []).filter((h) => h.tls);
    tlsPanel.hidden = !tlsHops.length;
    tlsPanel.innerHTML = tlsHops
      .map((h) => {
        const t = h.tls;
        const segment = (key, title, operation) => {
          const s = t[key];
          const mode =
            s.status === "skipped"
              ? "Étape ignorée"
              : s.enabled === true
                ? operation + " configuré"
                : s.enabled === false
                  ? "Sans profil TLS"
                  : "Profil indéterminé";
          const when = s.expires_at
            ? (s.expired ? "Expiré le " : "Échéance · ") +
              s.expires_at.slice(0, 10)
            : "Échéance inconnue";
          return `<article data-tls-side="${key}" data-verdict="${s.status}"><b>${esc(title)}</b> · ${mode}
        <p>${esc(s.profile || "Profil inconnu")} · SNI ${esc(s.sni || "non renseigné")}</p>
        <p>${esc(s.cert || "Certificat non relevé")} · <b>${esc(when)}</b></p>
        ${tlsExpiryNotice(s) ? `<p data-tls-expiry-warning="true"><strong>${esc(tlsExpiryNotice(s))}</strong></p>` : ""}
        <p>${esc(s.message)} ${esc(s.alert || "")}</p>
        ${key === "server" ? "Contrôle d’expiration · " + { strict: "rejet configuré", ignore: "ignoré", unknown: "inconnu" }[s.validation] : ""}</article>`;
        };
        return `<div class="tls-head"><b>${esc(h.device)} · ${esc(t.virtual)}</b> · ${t.source === "demo" ? "Scénario fictif" : t.source === "automatic" ? "Événement collecté" : "Relevé"} · ${esc(t.observed_at)} · ${esc(t.message)}</div>${t.event ? `<p class="tls-event" data-tls-event="${t.event.ambiguous ? "ambiguous" : "matched"}">${esc(tlsEventText(t))}</p>` : ""}<div class="tls-legs">${segment("client", "Client → VIP", "Déchiffrement")}${segment("server", t.member ? "BIG-IP → " + t.member + " · " + t.member_port : "BIG-IP → membre inconnu", "Rechiffrement")}</div>`;
      })
      .join("");
    const options = $("#path-options");
    const resultSet = model?.sets?.[network ? model.lastView : view];
    options.hidden = !resultSet;
    if (resultSet) {
      const count = resultSet.paths.length;
      const warning = resultSet.truncated
        ? "Limite atteinte · exploration partielle"
        : !resultSet.complete
          ? "Résultats indéterminés"
          : "";
      const selected = model.selected[network ? model.lastView : view];
      options.innerHTML = `<p>${count} ${model.query.roundtrip ? "aller" : "chemin"}${count > 1 ? "s" : ""} exploré${count > 1 ? "s" : ""}${warning ? " · " + warning : ""}</p><div class="path-choices">${resultSet.paths
        .map((path, i) => {
          const labels = path.hops.map((h) => {
            const member =
              h.virtual?.member ??
              (h.virtual && h.candidates?.[0]?.ip ? h.candidates[0] : null);
            return (
              h.device +
              (member
                ? " (" +
                  member.ip +
                  " · " +
                  member.port +
                  (member.route_domain !== undefined
                    ? " · RD " + member.route_domain
                    : "") +
                  ")"
                : "") +
              (h.context_link?.blocked ? " → " + h.context_link.to : "")
            );
          });
          const returns = path.return_paths;
          const asymmetric = returns?.paths.filter(
            (a) => a.verdict === "asymmetric",
          ).length;
          const summary =
            returns && path.status === "delivered"
              ? `<small>${returns.paths.length} retour${returns.paths.length > 1 ? "s" : ""} · ${asymmetric} asymétrique${asymmetric > 1 ? "s" : ""}${returns.truncated ? " · limite atteinte" : !returns.complete ? " · incomplet" : ""}</small>`
              : "";
          return `<button type="button" data-branch="${i}" data-outcome="${path.hops.some((h) => h.tls?.blocked_at) ? "denied" : esc(path.status)}" aria-pressed="${i === selected}"><b>${i + 1} · ${status(path)}</b> ${esc(labels.join(" → "))}${summary}</button>`;
        })
        .join("")}</div>`;
      for (const button of options.querySelectorAll("[data-branch]"))
        button.onclick = () => {
          const key = mode === "network" ? model.lastView : mode;
          model.selected[key] = Number(button.dataset.branch);
          model[key] = model.sets[key].paths[model.selected[key]];
          model.direction = "forward";
          model.returnSelected[key] = 0;
          showMap(key);
        };
    }
    draw = network
      ? drawOverview(nodes, edges, types())
      : drawTrace(
          r,
          $("#walk").checked,
          model.direction === "return" ? analysis?.divergence : null,
          model.direction === "return",
          model.direction === "return" ? analysis?.stateful : null,
        );
    viewport.innerHTML = draw.html;
    // Seules les routes effectivement empruntées sont surlignées dans l’inventaire.
    if (network && model) {
      // Indexer les branches une fois, même si plusieurs préfixes visent le même pair.
      const paths =
        model.direction === "return"
          ? returnSet
            ? returnSet.paths.map((item) => item.path).filter(Boolean)
            : [analysis.path]
          : resultSet?.paths || [model[model.lastView]];
      // Ne colorer que les segments propres à un type de retour.
      // Les segments communs à plusieurs verdicts restent neutres.
      const outcomes = new Map();
      const crossed = new Set(),
        stops = new Map(),
        used = new Map();
      for (const path of paths) {
        const verdict =
          model.direction === "return"
            ? (returnSet?.paths.find((a) => a.path === path) || analysis)
                .verdict
            : null;
        const record = (id, blocked) => {
          used.set(id, blocked ? "blocked" : "traversed");
          if (verdict)
            outcomes.set(
              id,
              outcomes.has(id) && outcomes.get(id) !== verdict
                ? "mixed"
                : verdict,
            );
        };
        for (const h of path.hops) {
          crossed.add(h.device);
          if (h.context_link && h.context_link.reason !== "route") {
            record(
              JSON.stringify([
                h.device,
                h.context_link.reason,
                h.context_link.next_hop,
              ]),
              h.context_link.blocked,
            );
          } else if (h.route) {
            record(
              JSON.stringify([h.device, h.route.prefix, h.route.next_hop]),
              h.context_link?.blocked,
            );
          }
        }
        const last = path.hops.at(-1)?.device;
        if (
          last &&
          path.status !== "delivered" &&
          stops.get(last) !== "blocked"
        )
          stops.set(last, path.status === "denied" ? "blocked" : "uncertain");
      }
      for (const el of viewport.querySelectorAll(".device-node")) {
        const name = nodes[el.dataset.node].label;
        if (crossed.has(name)) el.classList.add("crossed");
        if (
          model.direction === "return" &&
          analysis.divergence !== null &&
          analysis.observed[analysis.divergence] === name
        )
          el.classList.add("divergent");
        if (stops.has(name)) el.classList.add(stops.get(name));
      }
      for (const edge of viewport.querySelectorAll(".edge-route")) {
        const from = nodes[edge.dataset.from],
          to = nodes[edge.dataset.to],
          item = edges[edge.dataset.edge];
        const prefix =
          item.reason && item.reason !== "route" ? item.reason : item.label;
        const routeKey = JSON.stringify([
          from.label,
          prefix,
          to.type === "device" ? to.label : null,
        ]);
        const highlight = used.get(routeKey);
        if (highlight) edge.classList.add(highlight);
        if (outcomes.has(routeKey))
          edge.dataset.returnVerdict = outcomes.get(routeKey);
      }
    } else if (!network) model.lastView = view;
    canvas.dataset.status = network
      ? "overview"
      : tlsHops.some((h) => h.tls.blocked_at)
        ? "tls_blocked"
        : r.status;
    $("#map-layers").hidden = !network;
    $("#walk-toggle").hidden = network;
    $("#map-path").disabled = !model;
    $("#map-export").disabled = !r;
    $("#map-overview").setAttribute("aria-pressed", network);
    $("#map-path").setAttribute("aria-pressed", !network);
    const blockedReturn =
      model?.direction === "return" && analysis?.stateful?.status === "blocked";
    $("#map-summary").dataset.tone = network
      ? "all"
      : blockedReturn ||
          tlsHops.some((h) => h.tls.blocked_at) ||
          r.status === "denied"
        ? "stop"
        : r.status === "delivered" &&
            !tlsHops.some(
              (h) => h.tls.status === "risk" || h.tls.event?.ambiguous,
            )
          ? "ok"
          : "warn";
    set(
      "#map-summary",
      network
        ? devices.length + " équipements"
        : (blockedReturn
            ? "Refus journalisé"
            : model.direction === "return" && r.status === "delivered"
              ? "Route vers le réseau"
              : status(r)) +
            " · " +
            r.hops.length +
            " saut" +
            (r.hops.length === 1 ? "" : "s"),
    );
    info.textContent = network
      ? model
        ? (model.direction === "return"
            ? returnSet
              ? "Retours de l’aller " +
                (model.selected[key] + 1) +
                " · vert symétrique, orange asymétrique, bleu commun, gris indéterminé"
              : "Retour surligné"
            : resultSet
              ? "Chemins surlignés"
              : "Trajet surligné") +
          " · sélectionnez un nœud pour isoler ses liens."
        : "Sélectionnez un nœud pour isoler ses liens."
      : message(r);
    if (!devices.length)
      info.textContent =
        "Aucun équipement disponible. Importez une politique ou proposez une topologie.";
    search.value = "";
    set("#map-count", "");
    $("#map-inspect").hidden = true;
    tabs.hidden = !model?.future;
    if (model?.future) {
      set("#path-active", "Active · " + status(model.current));
      set("#path-future", "Demande · " + status(model.future));
    }
    for (const b of tabs.querySelectorAll("button"))
      b.setAttribute("aria-pressed", b.dataset.view === view);
    $("#map-detail").hidden = network;
    details.innerHTML = r ? renderPath(r, model.direction === "return") : "";
    fit();
  }
  function inspect(el) {
    for (const node of viewport.querySelectorAll(".chosen"))
      node.classList.remove("chosen");
    el?.classList.add("chosen");
    const r = active(),
      panel = $("#map-inspect");
    panel.hidden = true;
    if (!r) {
      const idx = el?.dataset.node,
        n = nodes[idx];
      for (const edge of viewport.querySelectorAll(".edge"))
        edge.classList.toggle(
          "dim",
          !!n && edge.dataset.from !== idx && edge.dataset.to !== idx,
        );
      info.textContent = n
        ? `${n.type === "device" ? "Équipement sélectionné" : "Réseau sélectionné"} · ${n.label || n.id} · ${n.rule_count || 0} règle(s)`
        : "Sélectionnez un nœud pour isoler ses liens.";
      return;
    }
    info.textContent = message(r);
    if (!el) return;
    const i = +el.dataset.pathIndex,
      h = r.hops[i];
    if (!h) {
      info.textContent =
        i < 0
          ? "Source · " + (r.hops[0]?.input.src || model.query.src)
          : (model.direction === "return"
              ? "Destination retour · " + r.flow.dst
              : "Cible demandée · " + model.query.dst) +
            " · " +
            message(r);
      return;
    }
    panel.innerHTML =
      '<button type="button" aria-label="Fermer les détails">×</button>' +
      details.querySelectorAll(".hop")[i].outerHTML;
    panel.hidden = false;
    panel.querySelector("button").onclick = () => inspect(null);
  }
  function find(next = false) {
    const q = search.value.trim().toLowerCase(),
      matches = [];
    for (const el of viewport.querySelectorAll("[data-search]")) {
      const hit =
        !!q &&
        (el.dataset.search + " " + el.textContent).toLowerCase().includes(q);
      el.classList.toggle("match", hit);
      if (hit) matches.push(el);
    }
    set("#map-count", q ? String(matches.length) : "");
    if (!q) inspect(null);
    if (!matches.length || (!next && matches.length !== 1)) return;
    const el =
      matches[
        (matches.findIndex((x) => x.classList.contains("chosen")) + 1) %
          matches.length
      ];
    inspect(el);
    if (!next) $("#map-inspect").hidden = true;
    const p = el.getBoundingClientRect(),
      b = canvas.getBoundingClientRect();
    pose.x += (b.left + b.right - p.left - p.right) / 2;
    pose.y += (b.top + b.bottom - p.top - p.bottom) / 2;
    apply();
    if (pose.k < 0.88) zoom(0.88 / pose.k);
  }
  search.oninput = () => find();
  search.onkeydown = (e) => {
    if (e.key === "Enter") find(true);
  };
  canvas.onwheel = (e) => {
    e.preventDefault();
    const b = canvas.getBoundingClientRect();
    zoom(e.deltaY < 0 ? 1.18 : 1 / 1.18, e.clientX - b.left, e.clientY - b.top);
  };
  canvas.onpointerdown = (e) => {
    if (e.button !== 0 || !e.isPrimary) return;
    drag = { x: e.clientX, y: e.clientY, pose: { ...pose }, id: e.pointerId };
    skipClick = false;
  };
  canvas.onpointermove = (e) => {
    if (!drag || drag.id !== e.pointerId || !e.buttons) return;
    const dx = e.clientX - drag.x,
      dy = e.clientY - drag.y;
    if (!skipClick && Math.hypot(dx, dy) < 4) return;
    skipClick = true;
    canvas.setPointerCapture(e.pointerId);
    pose.x = drag.pose.x + dx;
    pose.y = drag.pose.y + dy;
    apply();
  };
  canvas.onpointerup = canvas.onpointercancel = () => {
    drag = null;
  };
  canvas.onclick = (e) => {
    if (!skipClick) inspect(e.target.closest("[data-node],[data-path-index]"));
    skipClick = false;
  };
  canvas.onkeydown = (e) => {
    if (["Enter", " "].includes(e.key)) {
      e.preventDefault();
      inspect(e.target.closest("[data-node],[data-path-index]"));
    }
    if (e.key === "Escape") inspect(null);
    if (e.key === "+" || e.key === "-") zoom(e.key === "+" ? 1.25 : 0.8);
    if (["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown"].includes(e.key)) {
      e.preventDefault();
      pose.x += e.key === "ArrowLeft" ? 40 : e.key === "ArrowRight" ? -40 : 0;
      pose.y += e.key === "ArrowUp" ? 40 : e.key === "ArrowDown" ? -40 : 0;
      apply();
    }
  };
  $("#map-zoom-in").onclick = () => zoom(1.25);
  $("#map-zoom-out").onclick = () => zoom(0.8);
  $("#map-fit").onclick = () => {
    fit(true);
    inspect(null);
  };
  $("#map-expand").onclick = () => {
    const expanded = $("#map-shell").classList.toggle("expanded");
    $("#map-expand").setAttribute("aria-pressed", expanded);
    $("#map-expand").title = expanded ? "Réduire" : "Agrandir";
    fit();
  };
  $("#map-shell").onkeydown = (e) => {
    if (e.key === "Escape" && $("#map-shell").classList.contains("expanded"))
      $("#map-expand").click();
  };
  $("#walk").onchange = () => showMap(mode);
  $("#map-overview").onclick = () => showMap("network");
  $("#map-path").onclick = () => showMap(model.lastView);
  for (const b of tabs.querySelectorAll("button"))
    b.onclick = () => showMap(b.dataset.view);
  $("#map-layers").onchange = () => showMap("network");
  $("#map-export").onclick = () =>
    download(
      {
        query: model.query,
        version: state.current,
        view: mode,
        result: active(),
        direction: model.direction,
        selected: model.selected,
        returnSelected: model.returnSelected,
        ...(model[mode].return_analysis || model[mode].return_paths
          ? { forward: model[mode] }
          : {}),
        ...(model.sets ? { branches: model.sets } : {}),
      },
      "chemin-" + state.current,
    );
  const reset = () => {
    request++;
    if (model) {
      model = null;
      showMap("network");
    }
  };
  form.oninput = (event) => {
    if (event.target.name !== "tls_event" && form.elements.tls_event)
      form.elements.tls_event.value = "";
    reset();
  };
  form.onsubmit = async (e) => {
    e.preventDefault();
    const id = ++request;
    const query = Object.fromEntries(
      [...form.elements].filter((x) => x.name).map((x) => [x.name, x.value]),
    );
    if (form.querySelector('[name="multipath"]')?.checked)
      query.multipath = true;
    else delete query.multipath;
    if (form.querySelector('[name="roundtrip"]')?.checked)
      query.roundtrip = true;
    else delete query.roundtrip;
    if (!query.roundtrip || !query.return_device) delete query.return_device;
    const base = state.current;
    const current = await api("trace", { ...query, candidate: null, base });
    const future = query.candidate
      ? await api("trace", { ...query, base })
      : null;
    if (id !== request || !form.isConnected) return;
    // Une limite de calcul peut interrompre même la toute première branche.
    const firstPath = (set) =>
      set.paths[0] || {
        hops: [],
        flow: query,
        status: "budget",
        message:
          "Aucun chemin terminé dans le budget de calcul. Précisez le départ ou réduisez la topologie.",
      };
    const sets = query.multipath ? { current, future } : null;
    model = {
      current: sets ? firstPath(current) : current,
      future: sets && future ? firstPath(future) : future,
      query,
      sets,
      selected: { current: 0, future: 0 },
      returnSelected: { current: 0, future: 0 },
      direction:
        query.roundtrip && location.hash === "#carte/asymetrie" && !e.submitter
          ? "return"
          : "forward",
    };

    if (sets && query.tls_event) {
      const index = current.paths.findIndex((path) =>
        path.hops.some((h) => h.tls?.event?.reference === query.tls_event),
      );
      if (index >= 0) {
        model.selected.current = index;
        model.current = current.paths[index];
      }
    }
    if (
      sets &&
      query.roundtrip &&
      !e.submitter &&
      ["#carte/retours", "#carte/ha", "#carte/ha-refus"].includes(location.hash)
    ) {
      const index = model.current.return_paths?.paths.findIndex(
        (a) => a.verdict === "asymmetric",
      );
      if (index >= 0) {
        model.returnSelected.current = index;
        model.direction = "return";
      }
    }
    showMap("current");
    if (e.isTrusted && matchMedia("(max-width: 760px)").matches && e.submitter)
      $(
        sets
          ? "#path-options"
          : query.roundtrip
            ? "#return-options"
            : "#map-stage",
      ).scrollIntoView({
        block: "start",
      });
  };
  showMap("network");
  const observer = new ResizeObserver(() => {
    if (!canvas.isConnected) observer.disconnect();
    else fit();
  });
  observer.observe(canvas);
  if ((state.demo || window.preview) && devices.length) form.requestSubmit();
}
