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
  const active = () => (mode === "network" ? null : model[mode]);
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
    const k = whole ? scale : Math.max(scale, Math.min(w / 440, 0.84));
    pose = {
      x: Math.max(0, (w - k * draw.width) / 2),
      y: top + Math.max(0, (h - top - k * draw.height) / 2),
      k,
    };
    const r = active();
    if (
      !whole &&
      r &&
      r.status !== "delivered" &&
      r.hops.length &&
      k * draw.width > w
    ) {
      const stop = viewport.querySelector(
        '[data-path-index="' + (r.hops.length - 1) + '"]',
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
  function status(r) {
    return r.status === "denied"
      ? "Bloqué"
      : r.status === "delivered"
        ? "Réseau atteint"
        : "Indéterminé";
  }
  function showMap(view) {
    mode = view;
    const r = active(),
      network = !r;
    draw = network
      ? drawOverview(nodes, edges, types())
      : drawTrace(r, $("#walk").checked);
    viewport.innerHTML = draw.html;
    // Seules les routes effectivement empruntées sont surlignées dans l’inventaire.
    if (network && model) {
      const path = model[model.lastView];
      const byName = new Map(path.hops.map((h, i) => [h.device, i]));
      for (const el of viewport.querySelectorAll(".device-node")) {
        const index = byName.get(nodes[el.dataset.node].label);
        if (index === undefined) continue;
        el.classList.add("crossed");
        if (index === path.hops.length - 1 && path.status !== "delivered")
          el.classList.add(path.status === "denied" ? "blocked" : "uncertain");
      }
      const used = new Set(
        path.hops
          .filter((h) => h.route)
          .map((h) =>
            JSON.stringify([h.device, h.route.prefix, h.route.next_hop]),
          ),
      );
      for (const edge of viewport.querySelectorAll(".edge-route")) {
        const from = nodes[edge.dataset.from],
          to = nodes[edge.dataset.to];
        const prefix = edges[edge.dataset.edge].label;
        if (
          used.has(
            JSON.stringify([
              from.label,
              prefix,
              to.type === "device" ? to.label : null,
            ]),
          )
        )
          edge.classList.add("traversed");
      }
    } else if (!network) model.lastView = view;
    canvas.dataset.status = network ? "overview" : r.status;
    $("#map-layers").hidden = !network;
    $("#walk-toggle").hidden = network;
    $("#map-path").disabled = !model;
    $("#map-export").disabled = !r;
    $("#map-overview").setAttribute("aria-pressed", network);
    $("#map-path").setAttribute("aria-pressed", !network);
    $("#map-summary").dataset.tone = network
      ? "all"
      : r.status === "denied"
        ? "stop"
        : r.status === "delivered"
          ? "ok"
          : "warn";
    set(
      "#map-summary",
      network
        ? devices.length + " équipements"
        : status(r) +
            " · " +
            r.hops.length +
            " saut" +
            (r.hops.length === 1 ? "" : "s"),
    );
    info.textContent = network
      ? model
        ? "Trajet surligné · sélectionnez un nœud pour isoler ses liens."
        : "Sélectionnez un nœud pour isoler ses liens."
      : r.message;
    if (!devices.length)
      info.textContent =
        "Aucun équipement disponible. Importez une politique ou proposez une topologie.";
    search.value = "";
    set("#map-count", "");
    $("#map-inspect").hidden = true;
    tabs.hidden = !model?.future;
    for (const b of tabs.querySelectorAll("button"))
      b.setAttribute("aria-pressed", b.dataset.view === view);
    $("#map-detail").hidden = network;
    details.innerHTML = r ? renderPath(r) : "";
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
    info.textContent = r.message;
    if (!el) return;
    const i = +el.dataset.pathIndex,
      h = r.hops[i];
    if (!h) {
      info.textContent =
        i < 0
          ? "Source · " + model.query.src
          : "Cible demandée · " + model.query.dst + " · " + r.message;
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
  form.oninput = reset;
  form.onsubmit = async (e) => {
    e.preventDefault();
    const id = ++request;
    const query = Object.fromEntries(
      [...form.elements].filter((x) => x.name).map((x) => [x.name, x.value]),
    );
    const base = state.current;
    const current = await api("trace", { ...query, candidate: null, base });
    const future = query.candidate
      ? await api("trace", { ...query, base })
      : null;
    if (id !== request || !form.isConnected) return;
    model = { current, future, query };
    if (future) {
      set("#path-active", "Active · " + status(current));
      set("#path-future", "Demande · " + status(future));
    }
    showMap("current");
    if (e.isTrusted && matchMedia("(max-width: 760px)").matches && e.submitter)
      $("#map-stage").scrollIntoView({ block: "start" });
  };
  showMap("network");
  const observer = new ResizeObserver(() => {
    if (!canvas.isConnected) observer.disconnect();
    else fit();
  });
  observer.observe(canvas);
  if ((state.demo || window.preview) && devices.length) form.requestSubmit();
}
