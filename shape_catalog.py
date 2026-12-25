"""Persistent public additions and private shapes, layered over the packaged catalog."""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from threading import Lock

# Only the dashboard writes these catalogs. Its HTTP handlers run concurrently.
write_lock = Lock()


def state_dir(packaged: Path, fallback: Path | None = None) -> Path:
    configured = os.environ.get("SIFT_DIR", "").strip()
    return Path(configured) if configured else fallback or packaged.parent


def downloads_path(packaged: Path, state: Path) -> Path:
    return state / (packaged.stem + ".downloaded.json")


def read_catalog(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"version": 1, "shapes": []}
    if not isinstance(data, dict) or not isinstance(data.get("shapes"), list):
        raise ValueError(f"Invalid shape catalog: {path.name}")
    return data


def write_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    stream = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False)
    tmp = Path(stream.name)
    try:
        with stream:
            json.dump(value, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def load(packaged: Path, fallback: Path | None = None, *, include_private: bool = True) -> dict:
    state = state_dir(packaged, fallback)
    base = read_catalog(packaged)
    rows = {}

    def add(items, private=False):
        for row in items:
            if isinstance(row, dict) and isinstance(row.get("id"), str):
                rows.setdefault(row["id"], dict(row, transfer=False) if private else row)

    add(base["shapes"])
    folders = list(dict.fromkeys((state, packaged.parent)))
    for folder in folders:
        add(read_catalog(downloads_path(packaged, folder))["shapes"])
    if include_private:
        # Older standalone setups can keep the config and packaged catalog apart.
        for folder in dict.fromkeys((state, fallback or state, packaged.parent)):
            add(read_catalog(folder / "shapes.local.json")["shapes"], private=True)
    return {**base, "shapes": list(rows.values())}
