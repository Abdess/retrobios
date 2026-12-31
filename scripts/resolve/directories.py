"""Entries that name a directory, expanded to the files the collection holds under it."""

from __future__ import annotations

from core.memo import DerivedView
from resolve.entryscope import read_by_build


# The members found under each tail, kept per by_path_suffix index.
_directory_members_cache: DerivedView[dict[str, dict[str, str]]] = DerivedView(lambda _index: {})


def directory_members(db: dict, directory: str) -> dict[str, str]:
    """Files the collection holds under a directory an emulator reads whole.

    Returns {destination: sha1}, each destination starting with the directory
    as the profile writes it. The collection and the destination meet on a
    tail, so the members are the indexed tails that begin with it.

    A generic directory name can sit in two unrelated trees (``voice/``,
    ``data/``). Members that do not share one parent, or a destination two
    contents claim, would merge them into one emulator's directory: nothing
    is returned and the entry stays a reported gap.
    """
    tail = directory.strip("/")
    if not tail:
        return {}
    by_path_suffix = db.get("indexes", {}).get("by_path_suffix", {})
    found = _directory_members_cache(by_path_suffix)
    if tail in found:
        return found[tail]

    prefix = f"{tail}/"
    infix = f"/{prefix}"
    held: dict[str, list[str]] = {}
    parent: dict[str, str] = {}
    for key, sha1s in by_path_suffix.items():
        if key.startswith(prefix):
            held[key] = sha1s
            continue
        at = key.find(infix)
        if at > 0:
            member = key[at + 1:]
            if len(key[:at]) > len(parent.get(member, "")):
                parent[member] = key[:at]
    held = {
        dest: sha1s for dest, sha1s in held.items() if "/.variants/" not in dest
    }
    one_tree = len({parent.get(dest, "") for dest in held}) <= 1
    one_content = all(len(sha1s) == 1 for sha1s in held.values())
    members = (
        {dest: held[dest][0] for dest in sorted(held)}
        if one_tree and one_content
        else {}
    )
    found[tail] = members
    return members


def entry_members(db: dict, entry: dict, target: str, layout: str = "") -> dict[str, str]:
    """The members of a directory entry, at the directory ``target`` names.

    The collection may keep the tree under the profile's own layout, or under
    a folder name the core used before (``aliases:``). The first tail that
    answers gives the files, each placed below ``target``.
    """
    for tail in (layout, target, *(entry.get("aliases") or [])):
        members = directory_members(db, tail) if tail else {}
        if members:
            source, place = tail.strip("/") + "/", target.strip("/") + "/"
            return {
                place + dest[len(source):]: sha1
                for dest, sha1 in members.items() if dest.startswith(source)
            }
    return {}


def expand_directory_entries(
    files: list[dict], db: dict, standalone: bool = False
) -> list[dict]:
    """Replace each ``type: directory`` entry by the files held under it.

    A profile declares the directory its code walks, but what a pack can carry
    is the files. Each member keeps the entry's fields and is pinned to the
    content the collection holds at that destination. A directory nothing
    answers is kept as declared, one gap, and a member the profile also
    names as a file is left to that entry.
    """
    def destination(entry: dict) -> str:
        chosen = entry.get("standalone_path") if standalone else None
        return chosen or entry.get("path") or entry.get("name", "")

    if not any(entry.get("type") == "directory" for entry in files):
        return files
    # A file the profile names itself is left to that entry, in the same
    # build and below the same root: MAME's libretro floppy samples share
    # their path with the standalone tree RetroPie reads below roms/.
    named = {
        (entry.get("root") or "", destination(entry)) for entry in files
        if entry.get("type") != "directory" and read_by_build(entry, standalone)
    }
    expanded: list[dict] = []
    for entry in files:
        if entry.get("type") != "directory":
            expanded.append(entry)
            continue
        target = destination(entry)
        # A directory a platform moved (platform_layouts) is the profile's
        # tree at the platform's place: the collection holds it under the
        # layout path, and the platform's folder proves nothing (RetroDECK
        # hands MAME samplepath $bios_path/mame-sa/samples).
        # A layout tail two trees answer (MAME's hash/) leaves the
        # platform's own tail.
        layout = str(entry.get("layout_path") or "") if standalone else ""
        members = entry_members(db, entry, target, layout)
        if not members:
            expanded.append(entry)
            continue
        inherited = {
            key: value
            for key, value in entry.items()
            if key not in ("type", "standalone_path", "layout_path", "aliases")
        }
        expanded.extend(
            {**inherited, "name": dest, "path": dest, "sha1": sha1}
            for dest, sha1 in members.items()
            if (entry.get("root") or "", dest) not in named
        )
    return expanded
