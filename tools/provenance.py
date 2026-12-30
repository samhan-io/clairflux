# SPDX-License-Identifier: GPL-3.0-only
"""Contrôle éditorial avant publication. Les ressemblances nécessitent une revue humaine."""

import hashlib
import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Images de référence exclues de la distribution, quel que soit leur nom.
EXCLUDED = {"39c60d958fb9025755b6740bdfb6610c7b74419f1e1915ac02591560633cf189"}
MEDIA = {
    ".svg",
    ".svgz",
    ".ico",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".avif",
    ".bmp",
    ".pdf",
    ".woff",
    ".woff2",
    ".otf",
    ".ttf",
    ".mp4",
    ".webm",
}
SOURCE = {".html", ".css", ".js", ".mjs", ".svg"}
BRANDS = re.compile(r"tufin|algosec|securetrack|securechange|fireflow", re.IGNORECASE)
EMBED = re.compile(
    r"""(?:src\s*=\s*['"]|url\(\s*['"]?)(?:https?:)?//|data:(?:image|font|video)/""",
    re.IGNORECASE,
)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def inspect(name, data, record):
    path = Path(name)
    suffix = path.suffix.lower()
    if digest(data) in EXCLUDED:
        return "référence externe exclue"
    if suffix in SOURCE | {".json", ".py"}:
        data = data.replace(b"\r\n", b"\n")
    if suffix in SOURCE:
        text = data.decode("utf-8")
        if BRANDS.search(text) or BRANDS.search(name):
            return "marque de produit tiers dans l’interface"
        if EMBED.search(text):
            return "ressource distante ou incorporée à vérifier"
    if (
        suffix in MEDIA | SOURCE
        or name in {"build_demo.py", "tools/catalog.py"}
        or name.startswith(("static/", "site/"))
    ):
        if not record or record.get("sha256") != digest(data):
            return "fichier absent du registre ou contenu modifié"
        if any(
            not isinstance(record.get(k), str) or not record[k].strip()
            for k in ("origin", "license", "reviewed")
        ):
            return "origine, licence ou date de revue manquante"
    return None


def main():
    records = json.loads((ROOT / "docs/provenance.json").read_text(encoding="utf-8"))
    tracked = (
        subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT)
        .decode()
        .split("\0")
    )
    issues = []
    for name in sorted(set(filter(None, tracked)) | records.keys()):
        path = ROOT / name
        if not path.is_file() or path.is_symlink() or name not in tracked:
            issues.append(f"{name} · fichier non suivi ou absent")
            continue
        error = inspect(name, path.read_bytes(), records.get(name))
        if error:
            issues.append(f"{name} · {error}")
    if issues:
        raise SystemExit("\n".join(issues))
    print(f"Provenance vérifiée pour {len(records)} fichiers enregistrés.")


if __name__ == "__main__":
    main()
