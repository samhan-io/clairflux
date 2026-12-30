"use strict";

// Fragments SVG centrés dans un repère 32 × 32, sans fond ni élément SVG parent.
function nodeIcon(kind) {
  const icons = {
    firewall: `<path d="M16 3 27 7v8c0 6-5 11-11 14C10 26 5 21 5 15V7Z" fill="#d4f5ef" stroke-width="2"/><path d="M9 12h14M9 18h14" stroke="#14685f"/><rect x="12" y="10" width="4" height="4" rx="1" fill="#fff"/><rect x="17" y="16" width="4" height="4" rx="1" fill="#fff"/>`,
    router: `<ellipse cx="16" cy="11" rx="11" ry="4" fill="#eaf7f5"/><path d="M5 11v9c0 2.2 4.9 4 11 4s11-1.8 11-4v-9M5 11c0 2.2 4.9 4 11 4s11-1.8 11-4-4.9-4-11-4S5 8.8 5 11Z"/><path d="m11 10 3-2m-3 2 3 2m7-2-3-2m3 2-3 2" stroke="#16a393"/><path d="M9 20h.1m3 1h.1" stroke="#16a393" stroke-width="2"/>`,
    switch_l3: `<rect x="4" y="9" width="24" height="14" rx="3" fill="#eaf7f5"/><path d="M7 16h18m-15-3-3 3 3 3m12-6 3 3-3 3"/><path d="M14 12h4m-2-2v4m-2 6h4" stroke="#16a393"/>`,
    bigip: `<rect x="5" y="7" width="22" height="18" rx="3" fill="#eaf7f5"/><path d="M9 12h14M9 20h14M16 12v8m0-4-3-3m3 3 3-3"/><circle cx="10" cy="16" r="1" fill="#16a393" stroke="none"/><circle cx="22" cy="16" r="1" fill="#16a393" stroke="none"/>`,
    load_balancer: `<path d="M6 16h6m0 0 5-6h8m-13 6 5 6h8"/><path d="m22 7 3 3-3 3m0 6 3 3-3 3" stroke="#16a393"/><circle cx="7" cy="16" r="2" fill="#eaf7f5"/>`,
    gateway: `<path d="M7 25V9a3 3 0 0 1 3-3h12a3 3 0 0 1 3 3v16M5 25h22M12 25V11h8v14"/><path d="M9 18h14m-3-3 3 3-3 3" stroke="#16a393"/>`,
    network: `<circle cx="16" cy="16" r="4" fill="#eaf7f5"/><circle cx="7" cy="8" r="2"/><circle cx="25" cy="8" r="2"/><circle cx="7" cy="24" r="2"/><circle cx="25" cy="24" r="2"/><path d="m9 10 4 4m10-4-4 4M9 22l4-4m10 4-4-4" stroke="#16a393"/>`,
    source: `<rect x="5" y="6" width="22" height="16" rx="2" fill="#eaf7f5"/><path d="M5 19h22M13 22l-1 4m7-4 1 4m-10 0h12"/><path d="m10 12 3 3 5-5" stroke="#16a393"/>`,
    destination: `<rect x="8" y="4" width="16" height="24" rx="2" fill="#eaf7f5"/><path d="M8 11h16M8 18h16M12 8h.1M12 15h.1M12 22h.1"/><path d="M16 8h5m-5 7h5m-5 7h5" stroke="#16a393"/>`,
    cloud: `<path d="M9 23h14a5 5 0 0 0 .4-10A7.6 7.6 0 0 0 9 11a6 6 0 0 0 0 12Z" fill="#eaf7f5"/><path d="M11 18h10m-3-3 3 3-3 3" stroke="#16a393"/>`,
    target: `<circle cx="16" cy="16" r="10"/><circle cx="16" cy="16" r="6" stroke="#16a393"/><circle cx="16" cy="16" r="2" fill="#16a393" stroke="none"/>`,
    other: `<rect x="5" y="8" width="22" height="16" rx="3" fill="#eaf7f5"/><path d="M9 13h14M9 17h8M9 21h5"/><circle cx="23" cy="20" r="1" fill="#16a393" stroke="none"/>`,
    unknown: `<rect x="5" y="8" width="22" height="16" rx="3" fill="#eaf7f5"/><path d="M13 13a3 3 0 0 1 6 0c0 2-3 2-3 4m0 3h.1"/>`,
  };
  icons.target = icons.server = icons.destination;
  const fragment = Object.hasOwn(icons, kind) ? icons[kind] : icons.unknown;
  return `<g fill="none" stroke="#174e5a" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">${fragment}</g>`;
}
