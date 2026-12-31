"""The emulators and cores a Batocera tree registers package by package.

Until Batocera 43 es_systems.yml listed, under each system, the emulators and
cores that run it. From 44 each package ships `<name>.emulator.yml` and
`<core>.<emulator>.core.yml` files, its .mk registers them
(package/batocera/pkg-emulator-info.mk) and batocera-es-system builds
es_systems.cfg from the files of the packages a board selects
(python-src/batocera-es-system/batocera_es_system/registry.py). The files are
read here the way that registry reads them.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import NamedTuple

from model.safeparse import yaml_load_upstream

INFO_SUFFIXES = (".emulator.yml", ".core.yml")
# Definitions every emulator shares: they name no emulator (registry.py:675-677).
SHARED = frozenset({"_shared", "_global"})
PACKAGE_MACRO = "$(eval $(emulator-info-package))"

_ASSIGNED = re.compile(r"^(\w+)_EMULATOR_INFO\s*\+?=\s*(.*)$")
_REGISTER = re.compile(r"^\$\(eval \$\(call (register[\w-]*),(.*)\)\)\s*$")
_CONDITIONAL = re.compile(r"^(ifeq|ifneq|ifdef|ifndef)\b")
_VARIABLE = re.compile(r"^\$\((\w+)\)$")


def is_info_file(path: str) -> bool:
    return path.endswith(INFO_SUFFIXES)


class Identity(NamedTuple):
    """What a file name says: `<name>.emulator.yml`, `<core>.<emulator>.core.yml`,
    and a leading word more for an overlay of either."""

    kind: str
    name: str
    emulator: str
    overlay: bool


def identity(path: str) -> Identity:
    """An info file's kind, name and emulator, as registry.py:549-585 reads them."""
    file_name = path.rsplit("/", 1)[-1]
    if not file_name.endswith(".yml"):
        raise ValueError(f"{path} is no emulator or core file")
    kind, *rest = reversed(file_name[: -len(".yml")].rsplit(".", 3))
    if kind == "emulator" and rest:
        return Identity(kind, rest[0], rest[0], len(rest) > 1)
    if kind == "core" and len(rest) > 1:
        return Identity(kind, rest[1], rest[0], len(rest) > 2)
    raise ValueError(f"{path} is no emulator or core file")


@dataclass(frozen=True)
class When:
    """The test a file is registered under, none for a plain registration.

    `symbol` is a Kconfig symbol (register-if-kconfig), `variable` and
    `values` a make variable and the words it is compared with
    (register-if-one-of), `negated` the forms named if-not and if-none-of.
    """

    symbol: str = ""
    variable: str = ""
    values: frozenset[str] = frozenset()
    negated: bool = False


ALWAYS = When()


@dataclass(frozen=True)
class Registered:
    """One info file a package registers: `package` is the symbol that
    builds the package, `when` the test of the registration."""

    path: str
    package: str
    when: When = ALWAYS

    def holds(self, symbols: Collection[str]) -> bool:
        """Whether a build that turns `symbols` on registers the file."""
        if self.package not in symbols:
            return False
        if self.when.variable:
            raise RuntimeError(
                f"{self.path} is registered by the value of $({self.when.variable}), "
                "which this reader does not compute"
            )
        return not self.when.symbol or (self.when.symbol in symbols) != self.when.negated


def package_symbol(mk_path: str) -> str:
    """The Kconfig symbol of the package a .mk belongs to.

    Buildroot names a package after its folder and reads
    BR2_PACKAGE_<NAME> for it (package/pkg-generic.mk, `_KCONFIG_VAR`).
    """
    return "BR2_PACKAGE_" + _upper(mk_path.rsplit("/", 2)[-2])


def _upper(name: str) -> str:
    return re.sub(r"[-.]", "_", name).upper()


def _when(macro: str, arguments: list[str], where: str) -> When:
    """The test of a register call, as pkg-emulator-info.mk:45-71 defines them."""
    if macro == "register" and not arguments:
        return ALWAYS
    if macro in ("register-if-kconfig", "register-if-not-kconfig") and len(arguments) == 1:
        return When(symbol=arguments[0].strip(), negated=macro == "register-if-not-kconfig")
    if macro in ("register-if-one-of", "register-if-none-of") and len(arguments) == 2:
        variable = _VARIABLE.match(arguments[0].strip())
        if variable:
            return When(variable=variable.group(1), values=frozenset(arguments[1].split()),
                        negated=macro == "register-if-none-of")
    raise RuntimeError(f"{where}: {macro} is a registration this reader does not know")


def _registers(line: str, prefix: str, where: str) -> tuple[When, str] | None:
    """The test and the file names one .mk line registers, None for any other line."""
    assigned = _ASSIGNED.match(line)
    if assigned:
        if assigned.group(1) != prefix:
            raise RuntimeError(f"{where}: {assigned.group(1)}_EMULATOR_INFO is not this package's")
        return ALWAYS, assigned.group(2)
    call = _REGISTER.match(line)
    if not call:
        return None
    *arguments, names = call.group(2).split(",")
    return _when(call.group(1), arguments, where), names


def registrations(mk_path: str, text: str) -> list[Registered]:
    """The info files a package .mk registers, in the order it writes them.

    A package names them in <PKG>_EMULATOR_INFO or through the register
    macros, and emulator-info-package adds them to the list the build reads
    (pkg-emulator-info.mk:6-21): without that call they reach nothing. A
    registration inside a make conditional, or through a macro not read
    here, raises RuntimeError.
    """
    if PACKAGE_MACRO not in text:
        return []
    folder = mk_path.rsplit("/", 1)[0]
    package = package_symbol(mk_path)
    prefix = _upper(folder.rsplit("/", 1)[-1])
    found: list[Registered] = []
    depth = 0
    for line in text.replace("\\\n", " ").splitlines():
        stripped = line.strip()
        if _CONDITIONAL.match(stripped):
            depth += 1
        elif stripped.startswith("endif"):
            depth -= 1
        where = f"{mk_path}: {stripped}"
        registered = _registers(line, prefix, where)
        if registered is None:
            continue
        if depth:
            raise RuntimeError(f"{where}: a registration under a make conditional")
        when, names = registered
        found += [Registered(f"{folder}/{name}", package, when) for name in names.split()]
    return found


class Offer(NamedTuple):
    """One core a system can start: the names EmulationStation is given and
    the extensions the core reads for that system."""

    system: str
    emulator: str
    core: str
    extensions: tuple[str, ...]


@dataclass
class _System:
    name: str
    extensions: object = None
    disabled: bool = False
    as_emulator: str | None = None
    as_core: list[str] | None = None


@dataclass
class _Node:
    """An emulator or a core: its extensions and the systems it names."""

    name: str
    extensions: object = None
    systems: dict[str, _System] = field(default_factory=dict)
    cores: dict[str, _Node] = field(default_factory=dict)


def _word(value: object, where: str) -> str:
    """A name the file writes. Batocera reads these files as YAML 1.2: a
    scalar PyYAML reads as a boolean or a number is another name there."""
    if not isinstance(value, str):
        raise ValueError(f"{where}: {value!r} is not read as a name")
    return value


def _words(value: object, where: str) -> list[str]:
    return [_word(item, where) for item in (value if isinstance(value, list) else [value])]


def _overlaid(current: object, new: object) -> object:
    """Extensions an overlay writes over those held (registry.py:295-305)."""
    if isinstance(new, Mapping) and "values" not in new and current is not None:
        return {**new, "values": current}
    return new


def _resolved(extensions: object, parent: list[str], where: str) -> list[str]:
    """registry.py:242-269: a list replaces the parent's, a mapping edits it."""
    if isinstance(extensions, list):
        return _words(extensions, where)
    if extensions is None:
        return list(parent)
    if not isinstance(extensions, Mapping):
        raise ValueError(f"{where}: file_extensions is neither a list nor a mapping")
    values = _resolved(extensions.get("values", parent), parent, where)
    removed = set(_words(extensions.get("remove", []), where))
    kept = [value for value in values if value not in removed]
    return list(dict.fromkeys(kept + _words(extensions.get("add", []), where)))


def _system(entry: object, where: str) -> _System:
    if not isinstance(entry, Mapping):
        return _System(_word(entry, where))
    as_core = entry.get("as_core")
    return _System(
        name=_word(entry.get("name"), where),
        extensions=entry.get("file_extensions"),
        disabled=bool(entry.get("disabled")),
        as_emulator=None if entry.get("as_emulator") is None else _word(entry["as_emulator"], where),
        as_core=None if as_core is None else _words(as_core, where),
    )


def named_systems(text: str, where: str) -> list[str]:
    """The systems one emulator or core file names for itself, less those
    it disables."""
    data = _mapping(yaml_load_upstream(text), where)
    systems = [_system(entry, where) for entry in _entries(data, where)]
    return [system.name for system in systems if not system.disabled]


def _entries(data: Mapping, where: str) -> list:
    """The `systems` a file lists: a list, each item a name or a mapping."""
    systems = data.get("systems")
    if systems is None:
        return []
    if not isinstance(systems, list):
        raise ValueError(f"{where}: systems is not a list")
    return systems


def _node(name: str, data: Mapping, where: str) -> _Node:
    """registry.py:368-385, 459-469, 517-536."""
    node = _Node(name, extensions=data.get("file_extensions"))
    for entry in _entries(data, where):
        system = _system(entry, where)
        if system.name in node.systems:
            raise ValueError(f"{where}: system {system.name} is defined twice")
        node.systems[system.name] = system
    for core, core_data in _mapping(data.get("cores"), where).items():
        node.cores[_word(core, where)] = _node(core, _mapping(core_data, where), where)
    return node


def _overlay(node: _Node, data: Mapping, where: str) -> None:
    """registry.py:286-305, 315-324, 413-423, 502-514."""
    if "file_extensions" in data:
        node.extensions = _overlaid(node.extensions, data["file_extensions"])
    for entry in _entries(data, where):
        new = _system(entry, where)
        held = node.systems.get(new.name)
        if held is None:
            node.systems[new.name] = new
        elif isinstance(entry, Mapping):
            if "file_extensions" in entry:
                held.extensions = _overlaid(held.extensions, entry["file_extensions"])
            held.disabled = new.disabled
            held.as_emulator = new.as_emulator or held.as_emulator
            if "as_core" in entry:
                # registry.py:322-324 assigns the result of list.extend.
                held.as_core = None
    for core, core_data in _mapping(data.get("cores"), where).items():
        if core in node.cores:
            _overlay(node.cores[core], _mapping(core_data, where), where)
        else:
            node.cores[_word(core, where)] = _node(core, _mapping(core_data, where), where)


def _mapping(data: object, where: str) -> Mapping:
    if data is None:
        return {}
    if not isinstance(data, Mapping):
        raise ValueError(f"{where} is not a mapping")
    return data


def _offers(emulator: _Node, where: str) -> Iterator[Offer]:
    """registry.py:681-719: an emulator's own systems, those of its cores,
    or each of its systems under each of its cores, less the disabled ones."""
    own = _resolved(emulator.extensions, [], where)
    if not emulator.cores:
        for system in emulator.systems.values():
            name = system.as_emulator or emulator.name
            extensions = tuple(_resolved(system.extensions, own, where))
            for core in [] if system.disabled else system.as_core or [name]:
                yield Offer(system.name, name, core, extensions)
        return
    for node in emulator.cores.values():
        read = _resolved(node.extensions, own, where)
        for system in (emulator.systems or node.systems).values():
            if not system.disabled:
                yield Offer(system.name, emulator.name, node.name,
                            tuple(_resolved(system.extensions, read, where)))


class Registry:
    """Every info file the packages of a tree register.

    `registered` comes from registrations(), `texts` gives each file's YAML.
    """

    def __init__(self, registered: Iterable[Registered], texts: Mapping[str, str]) -> None:
        self.registered = tuple(registered)
        self._data = {
            entry.path: _mapping(yaml_load_upstream(texts[entry.path]), entry.path)
            for entry in self.registered
        }

    def _emulators(self, paths: list[str]) -> dict[str, _Node]:
        """registry.py:762-798 then 666-679: the files first, their
        overlays next, each core under its emulator last."""
        named = [(identity(path), path) for path in paths]
        emulators = {
            name.name: _node(name.name, self._data[path], path)
            for name, path in named if name.kind == "emulator" and not name.overlay
        }
        cores = {
            (name.emulator, name.name): _node(name.name, self._data[path], path)
            for name, path in named if name.kind == "core" and not name.overlay
        }
        for name, path in named:
            if not name.overlay:
                continue
            base = (emulators.get(name.name) if name.kind == "emulator"
                    else cores.get((name.emulator, name.name)))
            if base is not None:
                _overlay(base, self._data[path], path)
        for (emulator, core), node in cores.items():
            if emulator not in emulators:
                raise ValueError(f"core {core}.{emulator} references an unregistered emulator")
            if core in emulators[emulator].cores:
                raise ValueError(f"core {core} is registered twice for emulator {emulator}")
            emulators[emulator].cores[core] = node
        return emulators

    def offers(self, symbols: Collection[str] | None = None) -> list[Offer]:
        """What the files offer: every registered file, or with `symbols`
        the files a build that turns them on registers.

        The shared definitions name no emulator (registry.py:675-677):
        their files are left out, and the test they are registered under
        is not read.
        """
        paths = [
            entry.path for entry in self.registered
            if identity(entry.path).name not in SHARED
            and (symbols is None or entry.holds(symbols))
        ]
        return sorted(
            offer for name, emulator in self._emulators(paths).items()
            for offer in _offers(emulator, name)
        )


def tree_registry(
    paths: Iterable[str], read: Callable[[list[str]], Mapping[str, str]]
) -> tuple[Registry, list[str]]:
    """The registry of the tree `paths` lists, and the info files left out.

    A package registers the files of its own folder
    (pkg-emulator-info.mk:12-13), so the .mk files read are those of the
    folders that hold an info file. `read` gives the text of each path it
    is asked. An info file no .mk registers is returned unread: the build
    never loads it. A file registered and absent from the tree raises.
    """
    listed = list(paths)
    info_files = {path for path in listed if is_info_file(path)}
    folders = {path.rsplit("/", 1)[0] for path in info_files}
    makefiles = sorted(
        path for path in listed if path.endswith(".mk") and path.rsplit("/", 1)[0] in folders
    )
    texts = read(makefiles) if makefiles else {}
    registered = [entry for path in makefiles for entry in registrations(path, texts[path])]
    wanted = sorted({entry.path for entry in registered})
    absent = sorted(set(wanted) - info_files)
    if absent:
        raise RuntimeError(f"registered and absent from the tree: {', '.join(absent)}")
    return Registry(registered, read(wanted) if wanted else {}), sorted(info_files - set(wanted))


def offered_systems(offers: Iterable[Offer]) -> dict[str, dict]:
    """The offers in the shape es_systems.yml gave them until Batocera 43.

    system -> `emulators` (emulator -> core -> {}) and `extensions`, the
    sorted union of what its cores read (registry.py:730-741,
    es_systems.py:53-54), so one reader serves both trees.
    """
    found: dict[str, dict] = {}
    for offer in offers:
        system = found.setdefault(offer.system, {"emulators": {}, "extensions": set()})
        system["emulators"].setdefault(offer.emulator, {})[offer.core] = {}
        system["extensions"] |= set(offer.extensions)
    return {
        name: {"emulators": system["emulators"], "extensions": sorted(system["extensions"])}
        for name, system in sorted(found.items())
    }
