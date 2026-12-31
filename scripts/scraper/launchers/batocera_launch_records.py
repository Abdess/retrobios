"""Batocera's launcher layer since Batocera 44, read from batocera-launch.

The launch code that was configgen is now a class per emulator
(batocera_launch.py). What each class looks for under /userdata/bios and how
it hands it over is read here with ast, with the lines of the pinned
revision, into the same records the configgen readers write (batocera.py).

A class that no longer has the shape its reader knows raises
LauncherShapeError: an empty list would read as "this launcher looks for
nothing".
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable, Iterator
from typing import NamedTuple

from .batocera import Extraction, extraction, written_directories
from .batocera_config_writes import _config_writes, external_bios_sections, flagged_files
from .batocera_configgen import _config_option, _path_value, defined_paths
from .batocera_launch import (
    CORE_GROUP,
    EMULATORS,
    LIBRETRO,
    PYTHON_SRC,
    SYSTEM_FOLDER,
    LaunchTree,
)
from .batocera_launch_searches import duckstation, hatari, lexaloffle
from .configgen import (
    ROUTINES,
    Launcher,
    Routine,
    Source,
    _calls,
    _outermost,
    assigned_value,
    end_line,
)
from .configgen_sites import GenericSites, bios_sites

XEMU = f"{EMULATORS}/xemu.py"
MELONDS = f"{EMULATORS}/melonds.py"
X16EMU = f"{EMULATORS}/x16emu.py"
GSPLUS = f"{EMULATORS}/gsplus.py"
MUPEN64PLUS = f"{PYTHON_SRC}/batocera-launch-mupen64plus/batocera_launch_mupen64plus/emulator.py"


def xemu(tree: LaunchTree) -> list[Launcher]:
    return [_config_writes(tree, tree.source(XEMU), tree.emulator(XEMU))]


def mupen64plus(tree: LaunchTree) -> list[Launcher]:
    return [_config_writes(tree, tree.source(MUPEN64PLUS), tree.emulator(MUPEN64PLUS))]


def melonds(tree: LaunchTree) -> list[Launcher]:
    return external_bios_sections(tree, tree.source(MELONDS), tree.emulator(MELONDS))


def x16emu(tree: LaunchTree) -> list[Launcher]:
    return flagged_files(tree, tree.source(X16EMU), tree.emulator(X16EMU))


def gsplus(tree: LaunchTree) -> list[Launcher]:
    """config[key] = str(BIOS / self.config.get_str(option, default))."""
    src = tree.source(GSPLUS)
    configure = src.routine(tree.dialect.entry)
    found = []
    for node in ast.walk(configure):
        if not (
            isinstance(node, ast.Assign) and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Subscript)
            and isinstance(node.targets[0].slice, ast.Constant)
        ):
            continue
        value = node.value
        if isinstance(value, ast.Call) and ast.unparse(value.func) == "str" and len(value.args) == 1:
            value = value.args[0]
        if not (isinstance(value, ast.BinOp) and isinstance(value.op, ast.Div)):
            continue
        option = _config_option(value.right, tree.dialect.config)
        if (
            _path_value(value.left, tree.paths) == tree.bios
            and option is not None and isinstance(option[1], str)
        ):
            found.append((node, str(node.targets[0].slice.value), option[1], option[0]))
    if len(found) != 1:
        src.fail(f"expected one ROM path built from an option, found {len(found)}")
    node, key, name, option_name = found[0]
    return [Launcher(
        emulator=tree.emulator(GSPLUS), build="standalone", kind="fixed_name",
        names=[name], case_insensitive=False, search_dir=tree.bios,
        passes_to=key, depends_on_option=option_name,
        source_ref=src.ref([src.span(_outermost(configure, node))]),
    )]


# Classes that name files of their own BIOS folder, the folder of the system
# run (emulator.py `bios_dir`), in a section of the config they write: the
# module, and the info file its package registers, which lists the systems
# EmulationStation starts the class for. Chihiro left xemu for such a class
# in Batocera 44.
OWN_FOLDER_FILES = (
    (
        f"{PYTHON_SRC}/batocera-launch-xemu-chihiro/batocera_launch_xemu_chihiro/emulator.py",
        "package/batocera/emulators/xemu-chihiro/xemu-chihiro.emulator.yml",
    ),
)
# The module's own helper returning a table of the config by its dotted name.
SECTION_HELPER = "_section"


class SectionWrite(NamedTuple):
    """A file a method writes into a table of the config."""

    handle: str
    name: str
    condition: str | None
    spans: list[tuple[int, int]]


def _keyed_write(stmt: ast.Assign) -> tuple[str, str] | None:
    """(table, key) of `table[key] = value`, the key a literal."""
    target = stmt.targets[0]
    if not (
        len(stmt.targets) == 1 and isinstance(target, ast.Subscript)
        and isinstance(target.value, ast.Name) and isinstance(target.slice, ast.Constant)
    ):
        return None
    return target.value.id, str(target.slice.value)


def _handed(value: ast.expr) -> tuple[ast.expr, str | None]:
    """The path a value hands over and the test it is handed under:
    `str(f) if f.is_file() else ''` is `f` under `f.is_file()`."""
    condition = None
    if isinstance(value, ast.IfExp):
        condition = ast.unparse(value.test)
        value = value.body
    if isinstance(value, ast.Call) and ast.unparse(value.func) == "str" and len(value.args) == 1:
        value = value.args[0]
    return value, condition


def _section_name(src: Source, bound: ast.stmt | None, line: int) -> str:
    """The dotted name of the table a statement binds through the section helper."""
    assigned = assigned_value(bound) if bound is not None else None
    call = assigned[1] if assigned is not None else None
    name = call.args[1] if isinstance(call, ast.Call) and len(call.args) == 2 else None
    if not (
        isinstance(call, ast.Call) and ast.unparse(call.func) == SECTION_HELPER
        and isinstance(name, ast.Constant)
    ):
        src.fail(f"line {line}: a BIOS file written into a table {SECTION_HELPER} does not name")
    return str(name.value)


def _section_writes(
    src: Source, function: Routine, constants: dict[str, str], folder: str
) -> Iterator[SectionWrite]:
    """Each `table[key] = <file of folder>` of one method, `table` bound by
    the section helper. A write under a branch is not followed: it raises."""
    paths = defined_paths(function.body, constants)
    bound = {assigned[0]: stmt for stmt in function.body if (assigned := assigned_value(stmt))}
    for stmt in (node for node in ast.walk(function) if isinstance(node, ast.Assign)):
        write = _keyed_write(stmt)
        if write is None:
            continue
        table, key = write
        value, condition = _handed(stmt.value)
        path = _path_value(value, paths)
        if path is None or not path.startswith(f"{folder}/"):
            continue
        if not any(stmt is top for top in function.body):
            src.fail(f"line {stmt.lineno}: a BIOS file written under a branch")
        spans = [src.span(bound[table])] if table in bound else []
        section = _section_name(src, bound.get(table), stmt.lineno)
        if isinstance(value, ast.Name) and value.id in bound:
            spans.append(src.span(bound[value.id]))
        yield SectionWrite(
            f"[{section}] {key}", path[len(folder) + 1:], condition, [*spans, src.span(stmt)]
        )


def own_folder_files(
    tree: LaunchTree, modules: tuple[tuple[str, str], ...] = OWN_FOLDER_FILES
) -> list[Launcher]:
    launchers: list[Launcher] = []
    for path, info in modules:
        src = tree.source(path)
        src.function(SECTION_HELPER)
        constants = {**tree.paths, **tree.module_constants(path)}
        folder = constants.get("self.bios_dir")
        if folder is None:
            src.fail("names no BIOS folder of its own")
        writes = [
            write for method in tree.loaded(path)[0].body if isinstance(method, ROUTINES)
            for write in _section_writes(src, method, constants, folder)
        ]
        if not writes:
            src.fail("writes no file of its BIOS folder into its config")
        folders: list[tuple[list[str] | None, str]] = [(None, folder)]
        if SYSTEM_FOLDER in folder:
            folders = [
                ([system], folder.replace(SYSTEM_FOLDER, system)) for system in tree.systems(info)
            ]
        launchers.extend(
            Launcher(
                emulator=tree.emulator(path), systems=systems, build="standalone",
                kind="fixed_name", names=[write.name], case_insensitive=False,
                search_dir=search_dir, passes_to=write.handle,
                depends_on_option=write.condition, source_ref=src.ref(write.spans),
            )
            for systems, search_dir in folders for write in writes
        )
    return launchers


# Classes that hand the emulator a /userdata/bios folder: through its
# environment (Flycast's FLYCAST_BIOS_PATH), a key of the config it reads
# (amiberry.conf rom_path), or search paths of its command line (MAME's
# `-rompath`, `-samplepath`, `-artpath`, `-crosshairpath`, FS-UAE's
# `--kickstarts_dir`). Each is read with the uses reader KNULLI reads its
# generators with, and keeps the uses its pattern names.
HANDED_FOLDERS = (
    ("batocera-launch-flycast/batocera_launch_flycast/emulator.py", r"environment \w+"),
    ("batocera-launch/batocera_launch/emulators/amiberry.py", r"rom_path"),
    ("batocera-launch/batocera_launch/emulators/fsuae.py", r"command line --kickstarts_dir"),
    ("batocera-launch-mame/batocera_launch_mame/emulator.py", r"command line -\w+"),
)


def handed_folders(
    tree: LaunchTree, modules: tuple[tuple[str, str], ...] = HANDED_FOLDERS
) -> list[Launcher]:
    launchers: list[Launcher] = []
    for path, wanted in modules:
        kept = [
            launcher for launcher in bios_sites(tree, GenericSites(path, "passes_path"))
            if re.fullmatch(wanted, launcher.passes_to or "")
        ]
        if not kept:
            tree.source(f"{tree.generators}/{path}").fail(
                f"hands no /userdata/bios folder through {wanted}"
            )
        launchers += kept
    return launchers


# Classes that write their emulator a config line naming a BIOS folder:
# openMSX's filepool entries are written one by one, XRoar's rompath is one
# of the lines joined into xroar.conf.
WRITTEN_FOLDERS = (f"{EMULATORS}/openmsx.py", f"{EMULATORS}/xroar.py")


def _line(node: ast.expr, constants: dict[str, str]) -> str | None:
    """The text of a config line: a literal, or an f-string of path constants."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if not isinstance(node, ast.JoinedStr):
        return None
    parts = [
        str(part.value) if isinstance(part, ast.Constant)
        else _path_value(part.value, constants) if isinstance(part, ast.FormattedValue)
        else None
        for part in node.values
    ]
    return "".join(part for part in parts if part is not None) if None not in parts else None


def _joined_lines(tree: LaunchTree, path: str) -> list[tuple[str, str, ast.expr]]:
    """(directory, passes_to, line) for each line naming a BIOS folder in a
    list the class joins with newlines and writes to its config file."""
    src = tree.source(path)
    configure = src.routine(tree.dialect.entry)
    inside = re.compile(rf"{re.escape(tree.bios.rstrip('/'))}(?:/[^\s\"';]*)?")
    written = {
        node.id for call in _calls(configure, attr="write_text")
        for node in ast.walk(call) if isinstance(node, ast.Name)
    }
    found = []
    for stmt in ast.walk(configure):
        if not (
            isinstance(stmt, (ast.Assign, ast.AnnAssign))
            and isinstance(stmt.value, ast.List)
            and written & {n.id for n in ast.walk(stmt) if isinstance(n, ast.Name)}
        ):
            continue
        for element in stmt.value.elts:
            text = _line(element, tree.module_paths(path))
            named = inside.search(text) if text else None
            if text and named:
                found.append((named.group(0), f"written: {text.strip()}", element))
    return found


def written_folders(
    tree: LaunchTree, modules: tuple[str, ...] = WRITTEN_FOLDERS
) -> list[Launcher]:
    launchers: list[Launcher] = []
    for path in modules:
        src = tree.source(path)
        found = [
            (directory, passes_to, src.span(call))
            for directory, passes_to, call in written_directories(src, tree.bios)
        ] + [
            (directory, passes_to, (line.lineno, end_line(line)))
            for directory, passes_to, line in _joined_lines(tree, path)
        ]
        if not found:
            src.fail("hands no /userdata/bios directory through its config")
        launchers.extend(
            Launcher(
                emulator=tree.emulator(path), build="standalone", kind="passes_path",
                names=[], search_dir=directory, passes_to=passes_to,
                source_ref=src.ref([span]),
            )
            for directory, passes_to, span in found
        )
    return launchers


# Classes whose emulator finds its user folder from an environment variable
# the launch sets, with that variable. shadPS4 reads $XDG_DATA_HOME/shadPS4:
# Batocera 44 sets XDG_DATA_HOME where Batocera 43 entered the folder
# (os.chdir) before starting it.
ENVIRONMENT_HOMES = ((f"{EMULATORS}/shadps4.py", "XDG_DATA_HOME"),)


def environment_homes(
    tree: LaunchTree, modules: tuple[tuple[str, str], ...] = ENVIRONMENT_HOMES
) -> list[Launcher]:
    """Command(..., env={KEY: <folder>}), the same folder in every command."""
    launchers = []
    for path, variable in modules:
        src = tree.source(path)
        constants = {**tree.paths, **tree.module_constants(path)}
        given = [
            (value, _path_value(value, constants))
            for call in _calls(src.routine(tree.dialect.entry), name="Command")
            for keyword in call.keywords
            if keyword.arg == "env" and isinstance(keyword.value, ast.Dict)
            for key, value in zip(keyword.value.keys, keyword.value.values)
            if isinstance(key, ast.Constant) and key.value == variable
        ]
        folders = {folder for _value, folder in given}
        if len(folders) != 1 or None in folders:
            src.fail(f"the commands no longer set {variable} to one folder")
        launchers.append(Launcher(
            emulator=tree.emulator(path), build="standalone", kind="passes_path", names=[],
            search_dir=str(folders.pop()), passes_to=f"environment {variable}",
            source_ref=src.ref([(value.lineno, end_line(value)) for value, _folder in given]),
        ))
    return launchers


# libretro core classes whose option names the BIOS file the core opens.
FILE_OPTIONS = (
    (f"{LIBRETRO}/batocera_launch_libretro/cores/o2em.py", "o2em_bios"),
    (f"{LIBRETRO}/batocera_launch_libretro/cores/neocd.py", "neocd_bios"),
)


def core_file_options(
    tree: LaunchTree, options: tuple[tuple[str, str], ...] = FILE_OPTIONS
) -> list[Launcher]:
    """core_options.set_from_config(setting, [option], default=...)."""
    launchers = []
    for path, setting in options:
        src = tree.source(path)
        function = src.function("set_core_options")
        calls = [
            call for call in _calls(function, attr="set_from_config")
            if call.args and isinstance(call.args[0], ast.Constant) and call.args[0].value == setting
        ]
        if len(calls) != 1:
            src.fail(f"set_core_options no longer sets {setting} once")
        call = calls[0]
        named = call.args[1] if len(call.args) > 1 else None
        option = str(named.value) if isinstance(named, ast.Constant) else setting
        default = next((k.value for k in call.keywords if k.arg == "default"), None)
        if isinstance(default, ast.Constant):
            names, condition = [str(default.value)], None
        elif (
            isinstance(default, ast.IfExp)
            and isinstance(default.body, ast.Constant)
            and isinstance(default.orelse, ast.Constant)
        ):
            names = [str(default.body.value), str(default.orelse.value)]
            condition = ast.unparse(default.test)
        else:
            src.fail(f"{setting} has no literal default")
        launchers.append(Launcher(
            emulator=tree.emulator(path, CORE_GROUP), build="libretro", kind="core_option",
            names=names, passes_to=f"core option {setting}",
            depends_on_option=option if condition is None else f"{option} (default by {condition})",
            source_ref=src.ref([src.span(_outermost(function, call))]),
        ))
    return launchers


EXTRACTORS: tuple[Callable[[LaunchTree], list[Launcher]], ...] = (
    duckstation, hatari, xemu, own_folder_files, melonds, mupen64plus, x16emu, gsplus,
    lexaloffle, handed_folders, written_folders, core_file_options, environment_homes,
)


def extract_launchers(read: Callable[[str], str]) -> Extraction:
    """Every launcher record, read through `read(repo-relative path)`."""
    tree = LaunchTree(read)
    launchers = [launcher for extractor in EXTRACTORS for launcher in extractor(tree)]
    return extraction(launchers, tree.bios)
