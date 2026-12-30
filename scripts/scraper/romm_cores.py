"""RomM's EmulatorJS core tables, read from its backend module."""

from __future__ import annotations

import ast

# RomM 5.5 moved the tables from the frontend to this module. The heartbeat
# serves both as they are (backend/endpoints/heartbeat.py), and the player
# lays the nightly table over the stable one when netplay is on
# (getSupportedEJSCores, frontend/src/utils/index.ts).
CORES_PATH = "backend/utils/emulatorjs_cores.py"
STABLE_MAP = "EJS_CORES_BY_PLATFORM"
NIGHTLY_MAP = "EJS_NIGHTLY_CORES_BY_PLATFORM"

CoreMap = dict[str, tuple[list[str], int]]


def _assigned(node: ast.stmt) -> tuple[str | None, ast.expr | None]:
    """The name a module-level statement binds and the value it binds to it."""
    if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
        return node.target.id, node.value
    if isinstance(node, ast.Assign) and len(node.targets) == 1:
        target = node.targets[0]
        if isinstance(target, ast.Name):
            return target.id, node.value
    return None, None


def _core_names(name: str, slug: ast.expr | None, listed: ast.expr) -> tuple[str, list[str], int]:
    """One entry of a table: its slug, its cores in order, its line."""
    line = listed.lineno if slug is None else slug.lineno
    if not (isinstance(slug, ast.Constant) and isinstance(slug.value, str)):
        raise RuntimeError(f"{name}: the entry at line {line} has no literal slug")
    items = listed.elts if isinstance(listed, ast.List) else []
    cores = [
        item.value
        for item in items
        if isinstance(item, ast.Constant) and isinstance(item.value, str)
    ]
    if not cores or len(cores) != len(items):
        raise RuntimeError(f"{name}: {slug.value} at line {line} is not a list of core names")
    return slug.value, cores, line


def core_maps(source: str) -> dict[str, CoreMap]:
    """Both tables: slug -> (cores in the order listed, line of the entry).

    A table missing from the module, written as anything but a literal, or
    naming no core means the source changed shape: that raises instead of
    publishing a shorter list.
    """
    try:
        module = ast.parse(source)
    except SyntaxError as exc:
        raise RuntimeError(f"not a Python module: {exc}") from exc
    found: dict[str, CoreMap] = {}
    for node in module.body:
        name, value = _assigned(node)
        if name not in (STABLE_MAP, NIGHTLY_MAP):
            continue
        if not isinstance(value, ast.Dict):
            raise RuntimeError(f"{name} is not a literal table")
        entries = (_core_names(name, slug, listed) for slug, listed in zip(value.keys, value.values))
        found[name] = {slug: (cores, line) for slug, cores, line in entries}
    for name in (STABLE_MAP, NIGHTLY_MAP):
        if not found.get(name):
            raise RuntimeError(f"{name} not found in the RomM core module")
    return found
