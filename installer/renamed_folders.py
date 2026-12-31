"""Folders a core renames at its first start: files go where the core will find them."""
from __future__ import annotations

from pathlib import Path

from installer.host_fs import _exists

# The folder a core keeps its data in, and the name it had before. ParaLLEl
# Xbox360 renames the old one, saves included, only while the new one does not
# exist (libretro/core_data_folder.h:11-32): created here first, it would
# leave the saves behind.
RENAMED_BY_CORE = {"parallel-xbox360": "Xenia-Edge"}


def keep_former_folders(files: list[dict], bios_path: Path) -> tuple[list[dict], list[str]]:
    """The files, those of a folder the core has yet to rename placed in the
    folder it will rename, and the names of the folders kept so."""
    placed: list[dict] = []
    kept: dict[str, None] = {}
    pending: dict[Path, bool] = {}
    taken = {entry["dest"] for entry in files}
    for entry in files:
        parts = entry["dest"].split("/")
        at = next((i for i, part in enumerate(parts[:-1]) if part in RENAMED_BY_CORE), None)
        if at is None or entry.get("root"):
            placed.append(entry)
            continue
        parent, former = bios_path.joinpath(*parts[:at]), RENAMED_BY_CORE[parts[at]]
        folder = parent / parts[at]
        if folder not in pending:
            pending[folder] = _exists(parent / former) and not _exists(folder)
        if not pending[folder]:
            placed.append(entry)
            continue
        kept[former] = None
        dest = "/".join([*parts[:at], former, *parts[at + 1:]])
        if dest not in taken:
            taken.add(dest)
            placed.append({**entry, "dest": dest})
    return placed, list(kept)
