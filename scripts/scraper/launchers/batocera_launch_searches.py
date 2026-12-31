"""batocera-launch classes that search BIOS names or run a program from the
BIOS folder: DuckStation's region lists, Hatari's TOS, the Lexaloffle binaries."""

from __future__ import annotations

import ast

from model.launcherrecords import join_emulators
from .batocera_config_writes import _guard_message
from .batocera_configgen import _path_value
from .batocera_launch import EMULATORS, LaunchTree
from .batocera_searches import LANGUAGE_PLACEHOLDER, _raise_message, _string_lists, option_names
from .configgen import (
    Launcher,
    Routine,
    Source,
    _assigned_name,
    _calls,
    _innermost_function,
    _locate,
    _outermost,
    _mentions,
    _run,
    end_line,
)

DUCKSTATION = f"{EMULATORS}/duckstation.py"
HATARI = f"{EMULATORS}/hatari.py"
LEXALOFFLE = f"{EMULATORS}/lexaloffle.py"


def _bound_call(src: Source, function: str) -> tuple[Routine, list[ast.stmt], int]:
    """The routine, statement list and index of the one `<name> = <function>()`."""
    found = [
        node for node in ast.walk(src.tree)
        if isinstance(node, ast.Assign)
        and isinstance(node.value, ast.Call)
        and isinstance(node.value.func, ast.Name)
        and node.value.func.id == function
    ]
    if len(found) != 1:
        src.fail(f"expected one name bound to {function}(), found {len(found)}")
    scope = _innermost_function(src, found[0])
    located = _locate(scope, lambda stmt: stmt is found[0])
    if located is None:
        src.fail(f"the call of {function} is outside {scope.name}")
    return scope, located[0], located[1]


def _returned(src: Source, name: str) -> ast.expr:
    """What the property `self.<name>` returns."""
    function = src.function(name)
    body = function.body
    if len(body) != 1 or not isinstance(body[0], ast.Return) or body[0].value is None:
        src.fail(f"{name} is no longer one return")
    return body[0].value


def _dropped_slots(src: Source, scope: Routine, found_var: str) -> dict[str, str]:
    """slot -> the core the launch drops it for: `if self._legacy: found.pop(slot, None)`."""
    dropped: dict[str, str] = {}
    for node in ast.walk(scope):
        if not isinstance(node, ast.If):
            continue
        slots = [
            str(call.args[0].value) for stmt in node.body for call in _calls(stmt, attr="pop")
            if isinstance(call.func, ast.Attribute)
            and ast.unparse(call.func.value) == found_var
            and call.args and isinstance(call.args[0], ast.Constant)
        ]
        if not slots:
            continue
        test = node.test
        if not (
            isinstance(test, ast.Attribute)
            and isinstance(test.value, ast.Name) and test.value.id == "self"
        ):
            src.fail(f"line {node.lineno} drops {slots[0]} under a test that is no property")
        compared = _returned(src, test.attr)
        if not (
            isinstance(compared, ast.Compare)
            and ast.unparse(compared.left) == "self.core"
            and len(compared.ops) == 1 and isinstance(compared.ops[0], ast.Eq)
            and isinstance(compared.comparators[0], ast.Name)
        ):
            src.fail(f"{test.attr} no longer compares self.core to a constant")
        core = src.literal(src.assignment(compared.comparators[0].id).value, test.attr)
        dropped.update({slot: str(core) for slot in slots})
    return dropped


def _shared_slot(
    src: Source, scope: Routine, found_var: str, keys_name: str
) -> tuple[str, str]:
    """(slot, section) of `if x := found.get(slot)`: written to every region key."""
    branches = [
        (node, node.test.value.args[0].value) for node in ast.walk(scope)
        if isinstance(node, ast.If)
        and isinstance(node.test, ast.NamedExpr)
        and isinstance(node.test.value, ast.Call)
        and ast.unparse(node.test.value.func) == f"{found_var}.get"
        and len(node.test.value.args) == 1
        and isinstance(node.test.value.args[0], ast.Constant)
    ]
    if len(branches) != 1:
        src.fail(f"{scope.name} no longer branches once on a slot of {found_var}")
    branch, slot = branches[0]
    writes = _calls(branch, attr="set")
    sections = {
        str(call.args[0].value) for call in writes
        if call.args and isinstance(call.args[0], ast.Constant)
    }
    every_key = any(
        isinstance(node, ast.For) and ast.unparse(node.iter) == f"{keys_name}.values()"
        for stmt in branch.body for node in ast.walk(stmt)
    )
    by_region = any(
        len(call.args) > 1
        and isinstance(call.args[1], ast.Subscript)
        and ast.unparse(call.args[1].value) == keys_name
        for stmt in branch.orelse for call in _calls(stmt, attr="set")
    )
    if len(sections) != 1 or not every_key or not by_region:
        src.fail(f"the region paths are not written to one config section through {keys_name}")
    return str(slot), sections.pop()


def duckstation(tree: LaunchTree) -> list[Launcher]:
    """_BIOS_LISTS searched case-insensitively, first hit per region.

    One class runs both cores: the legacy one is refused the slot the class
    drops for it.
    """
    src = tree.source(DUCKSTATION)
    lists_node = src.assignment("_BIOS_LISTS")
    lists = _string_lists(src, lists_node.value, "_BIOS_LISTS")
    keys_node = src.assignment("_BIOS_REGION_KEYS")
    keys = src.literal(keys_node.value, "_BIOS_REGION_KEYS")
    if not isinstance(keys, dict) or not all(isinstance(key, str) for key in keys.values()):
        src.fail("_BIOS_REGION_KEYS is not a mapping of config keys")
    finder = src.function("_find_bios")
    listed = [
        call.func.value.id for call in _calls(finder, attr="iterdir")
        if isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name)
    ]
    if len(listed) != 1 or not _calls(finder, attr="lower"):
        src.fail("_find_bios no longer lists the BIOS directory and compares lowercased names")
    search_dir = tree.module_paths(DUCKSTATION).get(listed[0])
    if search_dir is None:
        src.fail("_find_bios lists a directory that is no path constant")

    scope, body, index = _bound_call(src, "_find_bios")
    found_var = _assigned_name(body[index])
    if found_var is None:
        src.fail("the _find_bios result is not bound to a name")
    message = _raise_message(src, scope, found_var)
    shared, section = _shared_slot(src, scope, found_var, "_BIOS_REGION_KEYS")
    dropped = _dropped_slots(src, scope, found_var)
    names = tree.loaded(DUCKSTATION)[1]
    if not set(dropped.values()) <= set(names):
        src.fail(f"a slot is dropped for a core no entry point names: {sorted(dropped.values())}")

    first, last = _run(body, index, lambda stmt: _mentions(stmt, {section}, {found_var}))
    ref = src.ref([
        (src.span(first)[0], end_line(last)),
        (finder.lineno, end_line(finder)),
        src.span(lists_node),
        src.span(keys_node),
    ])
    launchers = []
    for slot, searched in lists.items():
        written = list(keys.values()) if slot == shared else [keys[slot]] if slot in keys else []
        if not written:
            src.fail(f"_BIOS_LISTS slot {slot} is written nowhere")
        launchers.append(Launcher(
            emulator=join_emulators(name for name in names if name != dropped.get(slot)),
            build="standalone", kind="names_searched",
            slot=slot, names=searched, case_insensitive=True, search_dir=search_dir,
            passes_to=f"[{section}] {', '.join(written)}",
            fails_when_missing=message, fails_scope="emulator", source_ref=ref,
        ))
    return launchers


def _tos_name_parts(src: Source, finder: ast.FunctionDef) -> tuple[str, str, str]:
    """(marker, prefix, suffix) of the names _find_best_tos builds:
    `version if 'etos' in version else f'tos{version}'`, then
    `bios_dir / f'{bios_version}{lang}.img'`."""
    marked = [
        (str(node.test.left.value), str(node.orelse.values[0].value))
        for node in ast.walk(finder)
        if isinstance(node, ast.IfExp)
        and isinstance(node.test, ast.Compare)
        and isinstance(node.test.left, ast.Constant)
        and isinstance(node.test.ops[0], ast.In)
        and isinstance(node.orelse, ast.JoinedStr)
        and len(node.orelse.values) == 2
        and isinstance(node.orelse.values[0], ast.Constant)
    ]
    directory = finder.args.posonlyargs[0].arg if finder.args.posonlyargs else None
    built = [
        str(node.right.values[2].value)
        for node in ast.walk(finder)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div)
        and isinstance(node.left, ast.Name) and node.left.id == directory
        and isinstance(node.right, ast.JoinedStr)
        and len(node.right.values) == 3
        and all(isinstance(part, ast.FormattedValue) for part in node.right.values[:2])
        and isinstance(node.right.values[2], ast.Constant)
    ]
    if len(marked) != 1 or len(built) != 1:
        src.fail("_find_best_tos no longer builds <tos{version} or etos*><language>.img")
    return marked[0][0], marked[0][1], built[0]


def _raised_template(src: Source, finder: ast.FunctionDef) -> ast.JoinedStr:
    """The one formatted message every raise of the search carries."""
    templates = [
        node.exc.args[0] for node in ast.walk(finder)
        if isinstance(node, ast.Raise)
        and isinstance(node.exc, ast.Call) and node.exc.args
    ]
    spelled = {ast.unparse(template) for template in templates}
    if len(spelled) != 1 or not isinstance(templates[0], ast.JoinedStr):
        src.fail("_find_best_tos no longer raises one formatted message")
    return templates[0]


def _bound_names(stmt: ast.stmt) -> set[str]:
    """The names an assignment binds, a tuple target giving each of its names."""
    if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
        target: ast.expr = stmt.targets[0]
    elif isinstance(stmt, ast.AnnAssign):
        target = stmt.target
    else:
        return set()
    elements = target.elts if isinstance(target, ast.Tuple) else [target]
    return {element.id for element in elements if isinstance(element, ast.Name)}


def _flag_before(src: Source, command: ast.List, wanted: ast.expr | str) -> ast.Constant:
    """The `-flag` constant written right before an element of the command list."""
    for flag, value in zip(command.elts, command.elts[1:]):
        hit = value is wanted or (isinstance(value, ast.Name) and value.id == wanted)
        if hit and isinstance(flag, ast.Constant) and str(flag.value).startswith("-"):
            return flag
    return src.fail(f"line {command.lineno}: no flag hands the command its TOS and machine")


def hatari(tree: LaunchTree) -> list[Launcher]:
    """_find_best_tos: per machine, each TOS version in each language."""
    src = tree.source(HATARI)
    finder = src.function("_find_best_tos")
    languages_node = src.assignment("_ALL_LANGUAGES")
    languages = src.literal(languages_node.value, "_ALL_LANGUAGES")
    machines_node = src.assignment("_ALL_MACHINES_BIOS")
    machines = _string_lists(src, machines_node.value, "_ALL_MACHINES_BIOS")
    if not (
        isinstance(languages, (list, tuple)) and languages
        and all(isinstance(x, str) for x in languages)
    ):
        src.fail("_ALL_LANGUAGES is not a list of strings")
    marker, prefix, suffix = _tos_name_parts(src, finder)
    template = _raised_template(src, finder)

    configure = src.routine(tree.dialect.entry)
    calls = _calls(configure, name="_find_best_tos")
    commands = [
        node for node in ast.walk(configure)
        if isinstance(node, ast.List) and len(calls) == 1 and any(e is calls[0] for e in node.elts)
    ]
    if len(commands) != 1:
        src.fail("the TOS _find_best_tos returns is not put on the command line")
    call, command = calls[0], commands[0]
    directory = call.args[0] if call.args else None
    search_dir = _path_value(directory, tree.module_paths(HATARI))
    machine = call.args[1] if len(call.args) > 1 else None
    if search_dir is None or not isinstance(machine, ast.Name):
        src.fail("_find_best_tos is not given a path constant and a machine")
    tos_flag = _flag_before(src, command, call)
    machine_flag = _flag_before(src, command, machine.id)

    read = {node.id for node in ast.walk(call) if isinstance(node, ast.Name)}
    bound = [stmt for stmt in configure.body if _bound_names(stmt) & read]
    options = list(dict.fromkeys(
        name for stmt in bound for name in option_names(stmt, tree.dialect.config)
    ))
    tables = {node.id for stmt in bound for node in ast.walk(stmt) if isinstance(node, ast.Name)}
    ref = src.ref([
        *(src.span(stmt) for stmt in bound),
        (min(machine_flag.lineno, tos_flag.lineno), end_line(call)),
        (finder.lineno, end_line(finder)),
        src.span(languages_node),
        src.span(machines_node),
        *tree.constant_lines(HATARI, tables),
    ])
    launchers = []
    for name, versions in machines.items():
        message = "".join(
            str(part.value) if isinstance(part, ast.Constant) else name
            for part in template.values
        )
        launchers.append(Launcher(
            emulator=tree.emulator(HATARI), build="standalone", kind="names_searched",
            slot=name,
            names=[
                f"{v if marker in v else prefix + v}{{{LANGUAGE_PLACEHOLDER}}}{suffix}"
                for v in versions
            ],
            expands={LANGUAGE_PLACEHOLDER: list(languages)},
            case_insensitive=False, search_dir=search_dir,
            passes_to=f"{str(machine_flag.value)} {name} {str(tos_flag.value)} <file>",
            fails_when_missing=message, depends_on_option=", ".join(options),
            source_ref=ref,
        ))
    return launchers


def _fields(src: Source, name: str) -> list[str]:
    """The fields of a NamedTuple class, in the order its calls give them."""
    classes = [
        node for node in src.tree.body if isinstance(node, ast.ClassDef) and node.name == name
    ]
    if len(classes) != 1:
        src.fail(f"expected one class {name}, found {len(classes)}")
    return [
        stmt.target.id for stmt in classes[0].body
        if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name)
    ]


def _rendered(message: ast.JoinedStr, spelled: str, value: str) -> str:
    """An f-string message with the expression `spelled` replaced by its value."""
    return "".join(
        str(part.value) if isinstance(part, ast.Constant)
        else value if isinstance(part, ast.FormattedValue) and ast.unparse(part.value) == spelled
        else f"{{{ast.unparse(part.value if isinstance(part, ast.FormattedValue) else part)}}}"
        for part in message.values
    )


def _library_field(
    src: Source, configure: Routine, table: str
) -> tuple[str, list[tuple[int, int]]]:
    """The field of the system's paths put on LD_LIBRARY_PATH, and the lines doing it."""
    env = [
        (key, value)
        for call in _calls(configure, name="Command")
        for keyword in call.keywords
        if keyword.arg == "env" and isinstance(keyword.value, ast.Dict)
        for key, value in zip(keyword.value.keys, keyword.value.values)
        if isinstance(key, ast.Constant) and key.value == "LD_LIBRARY_PATH"
    ]
    if len(env) != 1 or env[0][0] is None:
        src.fail("the command environment no longer sets LD_LIBRARY_PATH once")
    key, value = env[0]
    read = {node.id for node in ast.walk(value) if isinstance(node, ast.Name)}
    bound = [
        stmt for stmt in ast.walk(configure)
        if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None
        and _assigned_name(stmt) in read
    ]
    fields = {
        node.attr for source in [value, *bound] for node in ast.walk(source)
        if isinstance(node, ast.Attribute) and ast.unparse(node.value) == table
    }
    if len(fields) != 1:
        src.fail("LD_LIBRARY_PATH is no longer built from one folder of the system's paths")
    spans = [
        *(src.span(_outermost(configure, stmt)) for stmt in bound),
        (src.span(key)[0], src.span(value)[1]),
    ]
    return fields.pop(), spans


def lexaloffle(tree: LaunchTree) -> list[Launcher]:
    """Per system, a binary under BIOS run as the command, its folder on LD_LIBRARY_PATH."""
    src = tree.source(LEXALOFFLE)
    constants = tree.module_paths(LEXALOFFLE)
    table = src.assignment("_SYSTEMS")
    configure = src.routine(tree.dialect.entry)
    lookups = [
        node for node in ast.walk(configure)
        if isinstance(node, ast.NamedExpr)
        and ast.unparse(node.value) == "_SYSTEMS.get(self.system)"
    ]
    if not isinstance(table.value, ast.Dict) or len(lookups) != 1:
        src.fail("configure no longer looks self.system up in the _SYSTEMS table")
    paths, lookup = lookups[0].target.id, src.span(lookups[0])
    command = [
        (node, head.attr) for node in ast.walk(configure)
        if isinstance(node, (ast.Assign, ast.AnnAssign))
        and _assigned_name(node) in tree.dialect.command
        and isinstance(node.value, ast.List) and node.value.elts
        and isinstance((head := node.value.elts[0]), ast.Attribute)
        and ast.unparse(head.value) == paths
    ]
    if len(command) != 1:
        src.fail("configure no longer starts the command with the binary it runs")
    command_stmt, binary = command[0]
    spelled = f"{paths}.{binary}"
    exists, missing = _guard_message(src, configure, lambda test: (
        ast.unparse(test) == f"{spelled}.exists()"
    ), f"{spelled}.exists()")
    access, not_executable = _guard_message(src, configure, lambda test: (
        ast.unparse(test) == f"os.access({spelled}, os.X_OK)"
    ), f"os.access({spelled}, os.X_OK)")
    library, handed = _library_field(src, configure, paths)

    prefix = tree.bios.rstrip("/") + "/"
    emulator = tree.emulator(LEXALOFFLE)
    launchers = []
    for key, value in zip(table.value.keys, table.value.values):
        if not (
            isinstance(key, ast.Constant) and isinstance(value, ast.Call)
            and isinstance(value.func, ast.Name) and not value.keywords
        ):
            src.fail("a _SYSTEMS entry is no longer a system and its paths")
        system = str(key.value)
        given = dict(zip(_fields(src, value.func.id), value.args))
        if binary not in given or library not in given:
            src.fail(f"the {system} paths have no {binary} or no {library}")
        path = _path_value(given[binary], constants) or ""
        folder = _path_value(given[library], constants) or ""
        if not path.startswith(prefix) or not folder.startswith(prefix):
            src.fail(f"the {system} entry runs no binary under {tree.bios}")
        entry = (key.lineno, end_line(value))
        launchers.append(Launcher(
            emulator=emulator, build="standalone", kind="fixed_name",
            slot=system, names=[path[len(prefix):]],
            case_insensitive=False, search_dir=tree.bios, passes_to="exec",
            fails_when_missing=", ".join(
                _rendered(message, spelled, path) for message in (missing, not_executable)
            ),
            source_ref=src.ref([
                entry, lookup, src.span(exists), src.span(access), src.span(command_stmt),
            ]),
        ))
        launchers.append(Launcher(
            emulator=emulator, build="standalone", kind="passes_path",
            slot=system, names=[], search_dir=folder,
            passes_to="environment LD_LIBRARY_PATH",
            source_ref=src.ref([entry, lookup, *handed]),
        ))
    if not launchers:
        src.fail("_SYSTEMS names no system")
    return launchers
