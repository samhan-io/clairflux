"use strict";

function drawOverview(nodes, edges, filters) {
  const indexById = new Map(nodes.map((node, index) => [node.id, index]));
  const isDevice = (index) => nodes[index].type === "device";
  const natTypes = new Set(["dnat", "snat", "cgnat", "vip", "pool"]);
  const links = edges.flatMap((edge, index) => {
    const from = indexById.get(edge.source);
    const to = indexById.get(edge.target);
    if (from === undefined || to === undefined) return [];
    const type = natTypes.has(edge.type) ? "nat" : edge.type;
    return [{ edge, index, from, to, type }];
  });

  // Seul le routage établit les composantes. Un réseau partagé par des règles
  // ou des traductions conserve sa position quand ces liens sont masqués.
  const neighbors = nodes.map(() => []);
  const deviceOut = nodes.map(() => 0);
  const deviceIn = nodes.map(() => 0);
  for (const { from, to, type } of links) {
    if (type !== "route") continue;
    neighbors[from].push(to);
    neighbors[to].push(from);
    if (isDevice(from) && isDevice(to)) {
      deviceOut[from]++;
      deviceIn[to]++;
    }
  }
  const seen = new Set();
  const components = [];
  nodes.forEach((node, index) => {
    if (node.type !== "device" || seen.has(index)) return;
    const members = [index];
    seen.add(index);
    for (let cursor = 0; cursor < members.length; cursor++) {
      for (const next of neighbors[members[cursor]]) {
        if (seen.has(next)) continue;
        members.push(next);
        seen.add(next);
      }
    }
    components.push(members);
  });
  components.sort(
    (a, b) => b.filter(isDevice).length - a.filter(isDevice).length,
  );

  const firstOwner = new Map();
  const positions = new Map();
  const frame = [];
  const width = 972;
  const maxColumns = 4;
  const panel = "#142e44";
  const border = "#315268";
  const upperStep = 90;
  const lowerStep = 104;
  const secondaryStep = 96;
  let left = 20;
  let top = 32;
  let shelfHeight = 0;
  for (const members of components) {
    const devices = members.filter(isDevice);
    // Une source de routes ouvre la composante. Le parcours garde proches les
    // équipements et, le cas échéant, les réseaux de transit qui les relient.
    const root = devices.reduce((best, current) =>
      (deviceIn[current] === 0 &&
        deviceOut[current] > 0 &&
        deviceIn[best] > 0) ||
      (deviceIn[current] === deviceIn[best] &&
        deviceOut[current] > deviceOut[best])
        ? current
        : best,
    );
    const order = [root];
    const visited = new Set(order);
    for (let cursor = 0; cursor < order.length; cursor++) {
      const current = order[cursor];
      for (const next of neighbors[current]) {
        if (visited.has(next)) continue;
        order.push(next);
        visited.add(next);
        if (isDevice(current) && !isDevice(next)) firstOwner.set(next, current);
      }
    }
    const orderedDevices = order.filter(isDevice);
    const attached = new Map(orderedDevices.map((index) => [index, []]));
    for (const index of order) {
      const owner = firstOwner.get(index);
      if (owner !== undefined) attached.get(owner).push(index);
    }
    const columns = orderedDevices.map((device) =>
      attached.get(device).length > 1 ? 224 : 168,
    );
    // Les grandes composantes passent à la ligne dans le même cadre.
    const rows = [];
    for (let cursor = 0; cursor < orderedDevices.length; cursor += maxColumns) {
      const devices = orderedDevices.slice(cursor, cursor + maxColumns);
      const widths = columns.slice(cursor, cursor + maxColumns);
      const rowWidth = widths.reduce((total, column) => total + column, 24);
      const maxAttached = Math.max(
        ...devices.map((device) => attached.get(device).length),
      );
      const upperRows = Math.ceil(maxAttached / 4);
      const lowerRows = Math.ceil(Math.max(0, maxAttached - 2) / 4);
      const spine = 74 + upperRows * upperStep;
      rows.push({
        devices,
        widths,
        rowWidth,
        spine,
        height: spine + lowerRows * lowerStep + 70,
      });
    }
    const boxWidth = rows.reduce(
      (maximum, row) => Math.max(maximum, row.rowWidth),
      0,
    );
    const boxHeight = rows.reduce((total, row) => total + row.height, 0);
    if (left + boxWidth > width - 20 && left > 20) {
      left = 20;
      top += shelfHeight + 22;
      shelfHeight = 0;
    }
    frame.push(
      `<rect class="map-component" x="${left}" y="${top}" width="${boxWidth}" height="${boxHeight}" rx="15" fill="${panel}" stroke="${border}"/>`,
    );
    let rowTop = top;
    rows.forEach(({ devices, widths, spine, height }, row) => {
      let columnLeft = left + 12;
      const ordered = row % 2 === 0 ? devices : [...devices].reverse();
      const rowWidths = row % 2 === 0 ? widths : [...widths].reverse();
      ordered.forEach((index, column) => {
        const x = columnLeft + rowWidths[column] / 2;
        const y = rowTop + spine;
        positions.set(index, { x, y, radius: 24 });
        attached.get(index).forEach((network, slot, items) => {
          const row = Math.floor(slot / 4);
          const above = slot % 4 < 2;
          const pairStart = row * 4 + (above ? 0 : 2);
          const paired = items.length > pairStart + 1;
          const dx = paired ? (slot % 2 ? 55 : -55) : 0;
          const dy = above ? -(76 + upperStep * row) : lowerStep * (row + 1);
          positions.set(network, { x: x + dx, y: y + dy, radius: 16 });
        });
        columnLeft += rowWidths[column];
      });
      rowTop += height;
    });
    left += boxWidth + 16;
    shelfHeight = Math.max(shelfHeight, boxHeight);
  }

  // Les réseaux sans route gardent tous leurs liens et sont rangés par équipement.
  const ownerScore = new Map();
  for (const link of links) {
    const device = isDevice(link.from) ? link.from : link.to;
    const network = device === link.from ? link.to : link.from;
    if (!isDevice(device) || isDevice(network)) continue;
    const score = link.type === "nat" ? 2 : 1;
    if (score <= (ownerScore.get(network) || 0)) continue;
    if (!positions.has(network)) firstOwner.set(network, device);
    ownerScore.set(network, score);
  }
  const visible = new Set();
  for (const link of links)
    if (filters.has(link.type)) {
      visible.add(link.from);
      visible.add(link.to);
    }
  const secondary = nodes
    .map((_, index) => index)
    .filter((index) => !positions.has(index) && visible.has(index));
  const deviceOrder = new Map(
    [...positions.keys()]
      .filter(isDevice)
      .map((index, order) => [index, order]),
  );
  secondary.sort(
    (a, b) =>
      (deviceOrder.get(firstOwner.get(a)) ?? Infinity) -
        (deviceOrder.get(firstOwner.get(b)) ?? Infinity) ||
      String(nodes[a].label || nodes[a].id).localeCompare(
        String(nodes[b].label || nodes[b].id),
      ),
  );
  const secondaryTop = top + shelfHeight + 28;
  const secondaryColumns = Math.max(1, Math.floor((width - 72) / 126));
  const secondaryRows = Math.ceil(secondary.length / secondaryColumns);
  if (secondary.length) {
    const panelHeight = 47 + secondaryStep * secondaryRows;
    frame.push(
      `<rect class="map-component" x="20" y="${secondaryTop}" width="${width - 40}" height="${panelHeight}" rx="15" fill="${panel}" stroke="${border}"/><text x="40" y="${secondaryTop + 28}" fill="#d0e3ef" font-size="12" font-weight="650">Réseaux sans route déclarée</text>`,
    );
    const step = (width - 64) / secondaryColumns;
    secondary.forEach((index, slot) => {
      const x = 32 + step * ((slot % secondaryColumns) + 0.5);
      const y =
        secondaryTop + 70 + secondaryStep * Math.floor(slot / secondaryColumns);
      positions.set(index, { x, y, radius: 16 });
    });
  }
  const height = Math.max(
    200,
    secondaryTop + secondaryStep * secondaryRows + (secondaryRows ? 68 : 0),
  );

  const styles = {
    route: { color: "#72eac1", opacity: ".92", weight: 1.9, dash: "" },
    nat: { color: "#f7bf77", opacity: ".74", weight: 1.65, dash: "2 4" },
    policy: { color: "#91bdf4", opacity: ".57", weight: 1.25, dash: "5 4" },
  };
  const markers = Object.entries(styles)
    .map(
      ([type, style]) =>
        `<marker id="overview-arrow-${type}" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto" markerUnits="userSpaceOnUse"><path d="M1 1 7 4 1 7" fill="none" stroke="#72eac1" stroke-opacity="${style.opacity}" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round"/></marker>`,
    )
    .join("");
  const pairs = new Map();
  for (const link of links) {
    const key = `${Math.min(link.from, link.to)}/${Math.max(link.from, link.to)}`;
    if (!pairs.has(key)) pairs.set(key, []);
    pairs.get(key).push(link);
  }
  const edgeMarkup = [];
  const routeMarkup = [];
  for (const parallel of pairs.values()) {
    const routeLinks = parallel.filter((link) => link.type === "route");
    const otherLinks = parallel.filter((link) => link.type !== "route");
    for (const group of [otherLinks, routeLinks]) {
      group.forEach(({ edge, index, from, to, type }, offset) => {
        const style = styles[type];
        if (!style || !filters.has(type)) return;
        const start = positions.get(from);
        const end = positions.get(to);
        const dx = end.x - start.x;
        const dy = end.y - start.y;
        const length = Math.hypot(dx, dy) || 1;
        const deviceRoute = type === "route" && isDevice(from) && isDevice(to);
        const skipColumn = deviceRoute && Math.abs(dx) > 226 && dy === 0;
        const lane = offset - (group.length - 1) / 2;
        const bias = type === "route" ? 0 : 18;
        const bend = 12 * lane + bias;
        const sign = from < to ? 1 : -1;
        const cx = (start.x + end.x) / 2 - ((sign * dy) / length) * bend;
        const cy =
          (start.y + end.y) / 2 +
          ((sign * dx) / length) * bend -
          (skipColumn ? 82 : 0);
        const boundary = (p) => {
          const direction =
            Math.max(Math.abs(cx - p.x), Math.abs(cy - p.y)) || 1;
          return {
            x: p.x + ((cx - p.x) / direction) * (p.radius + 3),
            y: p.y + ((cy - p.y) / direction) * (p.radius + 3),
          };
        };
        const a = boundary(start);
        const b = boundary(end);
        const d =
          from === to
            ? `M${start.x - 15},${start.y - 20} c-28 -31 58 -31 30 0`
            : `M${a.x},${a.y} Q${cx},${cy} ${b.x},${b.y}`;
        const label = edge.label || "";
        const contextName = edge.context_link || edge.vdom_link;
        const contextLabel = contextName ? " · " + contextName : "";
        const labelX = (a.x + b.x) / 4 + cx / 2;
        const labelY = (start.y + end.y) / 2 + 20 + offset * 18;
        const annotation =
          deviceRoute &&
          label &&
          !skipColumn &&
          from !== to &&
          group.length <= 3
            ? `<text class="map-edge-label" x="${labelX}" y="${labelY}" text-anchor="middle" fill="#b9f4df" stroke="${panel}" stroke-width="4" paint-order="stroke" font-size="10.5">${esc(label + contextLabel)}</text>`
            : "";
        const zones = [
          edge.source_zone && "Zone source " + edge.source_zone,
          edge.target_zone && "Zone cible " + edge.target_zone,
        ]
          .filter(Boolean)
          .join(" · ");
        const description = `${edge.type} · ${nodes[from].label || nodes[from].id} → ${nodes[to].label || nodes[to].id}${label ? " · " + label : ""}${contextLabel}${zones ? " · " + zones : ""}`;
        const layer = type === "route" ? routeMarkup : edgeMarkup;
        layer.push(
          `<g class="edge edge-${type}" data-edge="${index}" data-type="${type}" data-from="${from}" data-to="${to}"><title>${esc(description)}</title><path class="map-edge-line" d="${d}" fill="none" stroke="${style.color}" stroke-opacity="${style.opacity}" stroke-width="${style.weight}" stroke-dasharray="${style.dash || "none"}" marker-end="url(#overview-arrow-${type})"/>${annotation}</g>`,
        );
      });
    }
  }

  const nodeMarkup = nodes
    .map((node, index) => {
      if (!positions.has(index)) return "";
      const { x, y, radius } = positions.get(index);
      const device = isDevice(index);
      const label = String(node.label || node.id);
      const baseKind = device ? kinds[node.kind] || "Équipement" : "Réseau";
      const context = device
        ? contextProfile(node.profile || node).join(" · ")
        : "";
      const kind = context ? baseKind + " · " + context : baseKind;
      const lines = label.match(device ? /.{1,24}/gu : /.{1,16}/gu) || [label];
      const lineHeight = 12;
      const color = device ? "#00685d" : "#38546c";
      const iconScale = device ? 0.8 : 0.61;
      const iconOffset = -16 * iconScale;
      const nodeClasses = device ? "device-node" : "network-node";
      const text = lines
        .map(
          (line, i) =>
            `<tspan x="0" dy="${i ? lineHeight : 0}">${esc(line)}</tspan>`,
        )
        .join("");
      const subtitleText = (kind.match(/.{1,24}/gu) || [kind])
        .map(
          (line, i) =>
            `<tspan x="0" dy="${i ? lineHeight : 0}">${esc(line)}</tspan>`,
        )
        .join("");
      const subtitle = device
        ? `<text class="map-node-kind" x="0" y="${radius + 32 + (lines.length - 1) * lineHeight}" text-anchor="middle" fill="#bed5e5" stroke="${panel}" stroke-width="4" paint-order="stroke" style="font-size:10px">${subtitleText}</text>`
        : "";
      return `<g class="map-node ${nodeClasses}" data-node="${index}" data-search="${esc([label, kind, node.kind, node.id].filter(Boolean).join(" ").toLowerCase())}" tabindex="0" role="button" aria-label="${esc(kind + " · " + label)}" transform="translate(${x} ${y})"><title>${esc(kind + " · " + label)}</title><rect class="map-node-disc" x="${-radius}" y="${-radius}" width="${2 * radius}" height="${2 * radius}" rx="${device ? 9 : 6}" fill="${device ? "#def5ef" : "#edf5fb"}" stroke="${device ? "#72eac1" : "#8baec8"}" stroke-width="${device ? 1.8 : 1.35}"/><g transform="translate(${iconOffset} ${iconOffset}) scale(${iconScale})" style="color:${color}">${nodeIcon(device ? node.kind : "network")}</g><text class="map-node-label" x="0" y="${radius + 18}" text-anchor="middle" fill="#f3f8fc" stroke="${panel}" stroke-width="4" paint-order="stroke" style="font-size:${device ? 13 : 11}px;font-weight:${device ? 700 : 550}">${text}</text>${subtitle}</g>`;
    })
    .join("");
  const html = `<defs>${markers}</defs><g class="map-components">${frame.join("")}</g><g class="map-edges">${edgeMarkup.join("")}${routeMarkup.join("")}</g><g class="map-nodes">${nodeMarkup}</g>`;
  return { html, width, height };
}
