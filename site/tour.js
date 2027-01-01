// SPDX-License-Identifier: GPL-3.0-only
// Le moteur a déjà calculé chaque trajet lors de la génération du site.
(() => {
  const panel = document.querySelector("#demo");
  const controls = panel.querySelectorAll(".tour-options button");
  const path = panel.querySelector(".pathway");
  let current = 0;
  function play(index) {
    current = index;
    const example = window.clairfluxTour[index];
    controls.forEach((button, i) => button.setAttribute("aria-pressed", String(i === index)));
    panel.querySelector("a").href = example.href;
    path.replaceChildren(...example.steps.map(([caption, value], i) => {
      const row = document.createElement("div");
      const title = document.createElement("small");
      const detail = document.createElement("b");
      title.textContent = caption;
      detail.textContent = value;
      row.append(title, detail);
      row.style.animationDelay = (i * 280) + "ms";
      return row;
    }));
    path.classList.toggle("stopped", index !== 0);
  }
  controls.forEach((button, i) => button.addEventListener("click", () => play(i)));
  panel.querySelector(".tour-actions button").addEventListener("click", () => play(current));
  play(0);
})();
