"""Batocera's batocera-launch distributions as the launcher readers open them.

Since Batocera 44 the launch code is a set of Python distributions under
python-src/. batocera-launch holds most emulator classes, larger emulators
have their own (batocera-launch-mame, batocera-launch-libretro), and each
names its classes in the entry points of its pyproject.toml. The path
constants are batocera_common.paths, and an emulator class names its own
folders through properties (`self.bios_dir`), inherited or overridden.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable
from typing import NamedTuple

from model.launcherrecords import join_emulators
from ..emulator_info import named_systems
from .batocera_configgen import Dialect, LauncherTree, _path_value, defined_paths
from .configgen import LauncherPatternMissing, LauncherShapeError, Source, assigned_value

PYTHON_SRC = "python-src"
LAUNCH = f"{PYTHON_SRC}/batocera-launch"
PROJECT = f"{LAUNCH}/pyproject.toml"
EMULATORS = f"{LAUNCH}/batocera_launch/emulators"
COMMON_PATHS = f"{PYTHON_SRC}/python-batocera-common/batocera_common/paths.py"
LIBRETRO = f"{PYTHON_SRC}/batocera-launch-libretro"

# The entry-point groups batocera-launch loads its classes from
# (Emulator._load_class, batocera_launch_libretro's core loader).
EMULATOR_GROUP = "batocera_launch.emulators"
CORE_GROUP = "batocera_launch_libretro.cores"

# `async def configure(self) -> Command` fills `args` and reads self.config.
LAUNCH_DIALECT = Dialect("configure", "self.config", frozenset({"args"}))

# A distribution folder is its package name with dashes, but for these.
DISTRIBUTIONS = {"batocera_common": "python-batocera-common"}
# The packages python-src holds: an import of anything else leaves the tree.
IN_TREE = "batocera"

# What a class property spells its folders from, beside the path constants:
# the system the launch is for, as the platform records write it.
SYSTEM_FOLDER = "<system>"
MEMBER_PLACEHOLDERS = {"self.system": SYSTEM_FOLDER}
# The folder of the launched game, as resolve.launchers reads it.
GAME_FOLDER = {"self.rom.parent": "<rom directory>"}

_POINT = re.compile(r"""^(?:"([^"]+)"|([\w.-]+))\s*=\s*(['"])([\w.]+):(\w+)\3\s*(?:#.*)?$""")
_PROPERTIES = frozenset({"property", "cached_property"})


class ClassAt(NamedTuple):
    """A class definition and the module file holding it."""

    path: str
    node: ast.ClassDef

    @property
    def key(self) -> tuple[str, str]:
        return self.path, self.node.name


def entry_points(path: str, text: str, group: str) -> dict[str, tuple[str, str]]:
    """name -> (module, class) of one entry-point group of a pyproject.toml.

    The table is read line by line: `name = 'module:Class'` under
    `[project.entry-points."<group>"]`. Any other line there raises, since
    a line skipped is an emulator the reader no longer knows.
    """
    header = f'[project.entry-points."{group}"]'
    lines = text.splitlines()
    if header not in (line.strip() for line in lines):
        raise LauncherPatternMissing(path, f"entry points {group}")
    start = next(i for i, line in enumerate(lines) if line.strip() == header)
    points: dict[str, tuple[str, str]] = {}
    for number, line in enumerate(lines[start + 1:], start + 2):
        line = line.strip()
        if line.startswith("["):
            break
        if not line or line.startswith("#"):
            continue
        match = _POINT.match(line)
        if match is None:
            raise LauncherShapeError(f"{path}:{number}: not an entry point: {line}")
        quoted, bare, _quote, module, cls = match.groups()
        points[quoted or bare] = (module, cls)
    if not points:
        raise LauncherShapeError(f"{path}: the entry points {group} name nothing")
    return points


def _merged(sequences: list[list[ClassAt]]) -> list[ClassAt]:
    """The C3 merge Python orders base classes with."""
    merged: list[ClassAt] = []
    pending = [list(sequence) for sequence in sequences if sequence]
    while pending:
        head = next(
            (seq[0] for seq in pending
             if not any(seq[0].key == other.key for rest in pending for other in rest[1:])),
            None,
        )
        if head is None:
            names = ", ".join(seq[0].node.name for seq in pending)
            raise LauncherShapeError(f"no consistent order for the base classes {names}")
        merged.append(head)
        pending = [
            kept for seq in pending
            if (kept := [cls for cls in seq if cls.key != head.key])
        ]
    return merged


def _returned(function: ast.FunctionDef) -> ast.expr | None:
    """The expression a property returns, when its body is that return alone."""
    body = [
        stmt for stmt in function.body
        if not (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant))
    ]
    if len(body) == 1 and isinstance(body[0], ast.Return):
        return body[0].value
    return None


def _is_property(function: ast.FunctionDef) -> bool:
    return any(
        isinstance(decorator, ast.Name) and decorator.id in _PROPERTIES
        for decorator in function.decorator_list
    )


class LaunchTree(LauncherTree):
    """The batocera-launch distributions at one revision, read through `read(path)`."""

    dialect = LAUNCH_DIALECT

    def __init__(self, read: Callable[[str], str]) -> None:
        super().__init__(read)
        self.generators = PYTHON_SRC
        self.paths_module = COMMON_PATHS
        self._module_paths: dict[str, dict[str, str]] = {}
        self._points: dict[tuple[str, str], dict[str, tuple[str, str]]] = {}
        self.paths = self.module_paths(COMMON_PATHS)
        if "BIOS" not in self.paths:
            self.source(COMMON_PATHS).fail("no BIOS path constant")
        self.bios = self.paths["BIOS"]

    def module_file(self, importer: str, node: ast.ImportFrom) -> str | None:
        """The file an import statement of `importer` reads, None outside python-src.

        A dotted module is a file of its package, a single name the package
        itself: `batocera_launch_mame_common.paths` is paths.py,
        `batocera_launch` its __init__.
        """
        parts = (node.module or "").split(".") if node.module else []
        if node.level:
            folder = importer.rsplit("/", node.level)[0]
            return f"{'/'.join([folder, *parts])}.py" if parts else f"{folder}/__init__.py"
        if not parts or not parts[0].startswith(IN_TREE):
            return None
        root = f"{PYTHON_SRC}/{DISTRIBUTIONS.get(parts[0], parts[0].replace('_', '-'))}"
        if len(parts) == 1:
            return f"{root}/{parts[0]}/__init__.py"
        return f"{root}/{'/'.join(parts)}.py"

    def exports(self, path: str) -> Source:
        """The module at `path`, or the stub a lazily loaded package exports from.

        batocera_launch's __init__ attaches its sibling __init__.pyi
        (lazy_loader.attach_stub), which holds the imports.
        """
        src = self.source(path)
        lazy = any(
            isinstance(node, ast.Attribute) and node.attr == "attach_stub"
            for node in ast.walk(src.tree)
        )
        if lazy and path.endswith("/__init__.py"):
            return self.source(f"{path.removesuffix('.py')}.pyi")
        return src

    def module_paths(self, path: str) -> dict[str, str]:
        """The path constants a module names: those it imports from a paths
        module, then the ones it defines."""
        if path in self._module_paths:
            return self._module_paths[path]
        known: dict[str, str] = {}
        for node in self.source(path).tree.body:
            if isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[-1] == "paths":
                origin = self.module_file(path, node)
                exported = self.module_paths(origin) if origin else {}
                known.update(
                    (alias.asname or alias.name, exported[alias.name])
                    for alias in node.names if alias.name in exported
                )
            else:
                known = defined_paths([node], known)
        self._module_paths[path] = known
        return known

    def points(self, path: str, group: str) -> dict[str, tuple[str, str]]:
        """The entry points of `group` in the distribution holding `path`."""
        project = "/".join([*path.split("/")[:2], "pyproject.toml"])
        if (project, group) not in self._points:
            self._points[project, group] = entry_points(project, self._read(project), group)
        return self._points[project, group]

    def loaded(self, path: str, group: str = EMULATOR_GROUP) -> tuple[ast.ClassDef, list[str]]:
        """The class of the module at `path` its distribution loads, and the
        names it loads it for.

        An entry point names the module or a package above it that exports
        the class (`batocera_launch_flycast:Flycast` is emulator.py's).
        """
        src = self.source(path)
        module = ".".join(path.removesuffix(".py").split("/")[2:])
        classes = {node.name: node for node in src.tree.body if isinstance(node, ast.ClassDef)}
        names: dict[str, list[str]] = {}
        for name, (target, cls) in self.points(path, group).items():
            if cls in classes and (module == target or module.startswith(f"{target}.")):
                names.setdefault(cls, []).append(name)
        if len(names) != 1:
            src.fail(f"expected one class loaded through {group}, found {len(names)}")
        ((cls, loaded),) = names.items()
        return classes[cls], loaded

    def emulator(self, path: str, group: str = EMULATOR_GROUP) -> str:
        """The names batocera-launch loads the module at `path` for."""
        return join_emulators(self.loaded(path, group)[1])

    def emulator_of(self, path: str) -> str:
        return self.emulator(f"{self.generators}/{path}")

    def systems(self, info: str) -> list[str]:
        """The systems the info file at `info` registers its emulator for:
        those EmulationStation starts the emulator's class with."""
        try:
            found = named_systems(self._read(info), info)
        except ValueError as e:
            raise LauncherShapeError(str(e)) from e
        if not found:
            raise LauncherShapeError(f"{info}: names no system")
        return found

    def _class(self, path: str, name: str) -> ClassAt | None:
        """The class `name` stands for in the module at `path`, followed
        through the imports that stay in python-src."""
        src = self.exports(path)
        for node in src.tree.body:
            if isinstance(node, ast.ClassDef) and node.name == name:
                return ClassAt(src.path, node)
        for node in src.tree.body:
            if not isinstance(node, ast.ImportFrom):
                continue
            for alias in node.names:
                if (alias.asname or alias.name) != name:
                    continue
                origin = self.module_file(src.path, node)
                return self._class(origin, alias.name) if origin else None
        return None

    def _order(self, cls: ClassAt) -> list[ClassAt]:
        """A class and its bases in the order Python resolves an attribute."""
        bases = [
            found for base in cls.node.bases
            if isinstance(base, ast.Name) and (found := self._class(cls.path, base.id)) is not None
        ]
        return [cls, *_merged([*(self._order(base) for base in bases), bases])]

    def members(self, path: str) -> dict[str, str]:
        """`self.<property>` -> the folder the emulator class of `path` returns for it.

        A property is read where its body is one return of a path. An
        override that is not one hides the inherited folder, it never keeps
        it: the launch code no longer says where the folder is.
        """
        cls, _names = self.loaded(path)
        members: dict[str, str] = {}
        for owner in reversed(self._order(ClassAt(path, cls))):
            for node in owner.node.body:
                if not isinstance(node, ast.FunctionDef) or not _is_property(node):
                    continue
                known = {**self.module_paths(owner.path), **MEMBER_PLACEHOLDERS, **members}
                value = _path_value(_returned(node), known)
                if value is None:
                    members.pop(f"self.{node.name}", None)
                else:
                    members[f"self.{node.name}"] = value
        return members

    def module_constants(self, path: str) -> dict[str, str]:
        return {**self.module_paths(path), **self.members(path), **GAME_FOLDER}

    def constant_lines(self, path: str, names: set[str]) -> list[tuple[int, int]]:
        """The lines of the module-level assignments binding `names`."""
        src = self.source(path)
        return [
            src.span(node) for node in src.tree.body
            if isinstance(node, (ast.Assign, ast.AnnAssign))
            and (assigned := assigned_value(node)) is not None and assigned[0] in names
        ]
