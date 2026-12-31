"""The name a person reads for each system, and the console sections that give it."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from pathlib import Path

from model.collection import (
    SECTION_LABELS,
    PROGRAM_TOPS,
    group_by_manufacturer,
)
from model.manufacturers import manufacturer_slug
from model.systemtables import SYSTEM_NAMES, SYSTEM_PARENTS


@dataclass(frozen=True)
class ConsoleSections:
    """The console sections a collection files: every (manufacturer,
    console) pair, by normalized id and by the name its heading reads, the
    program names (casefolded) whose headings name no system, and the
    heading each labelled section shows in place of its folder."""
    index: Mapping[str, set[tuple[str, str]]]
    programs: AbstractSet[str]
    pairs: AbstractSet[tuple[str, str]]
    by_name: Mapping[str, set[tuple[str, str]]]
    labels: Mapping[tuple[str, str], str]


def console_sections(
    sections: dict[str, dict] | set[tuple[str, str]],
    programs: Iterable[str] = (),
    labels: Mapping[tuple[str, str], str] = SECTION_LABELS,
) -> ConsoleSections:
    """The sections ``sections`` carries: a map of each manufacturer to its
    consoles, as the system pages group them, or a set of (manufacturer,
    console) pairs. ``programs`` are the emulator names, which never name a
    system. ``labels`` are the headings the grouping gave
    (model.collection.Grouping.labels)."""
    pairs = section_pairs_of(sections)
    by_name: dict[str, set[tuple[str, str]]] = {}
    for mfr, console in pairs:
        for name in {heading_name(mfr, console, labels).casefold(), console.casefold()}:
            by_name.setdefault(name, set()).add((mfr, console))
    return ConsoleSections(
        console_index(pairs),
        frozenset(name.casefold() for name in programs),
        frozenset(pairs),
        by_name,
        labels,
    )


def collection_sections(
    db: dict, profiles: dict[str, dict], bios_dir: Path,
) -> ConsoleSections:
    """The console sections of a collection: its database, the bios folder
    it describes and every emulator profile, aliases included."""
    grouping = group_by_manufacturer(db, bios_dir=bios_dir, profiles=profiles)
    return console_sections(grouping.sections, program_names(profiles), grouping.labels)


def program_names(profiles: dict[str, dict]) -> set[str]:
    """Every name an emulator profile goes by: its key, its emulator and
    display names."""
    names = {str(key) for key in profiles}
    for profile in profiles.values():
        names.update(
            str(profile[field]) for field in ("emulator", "display_name")
            if profile.get(field)
        )
    return names


def section_pairs_of(sections: dict[str, dict] | set[tuple[str, str]]) -> set[tuple[str, str]]:
    """Every (manufacturer, console) section the system pages carry.

    ``sections`` maps each manufacturer to its consoles or is a set of
    pairs. A reviewed parent under a maker the pages carry is a section even
    with no folder of its own: the Atom's sets sit under bios/Arcade, and
    the system pages file them under Acorn
    (sitegen.systempages.arcade_board_sections).
    """
    pairs = (
        {(mfr, console) for mfr, consoles in sections.items() for console in consoles}
        if isinstance(sections, dict) else set(sections)
    )
    makers = {mfr for mfr, _console in pairs}
    pairs |= {parent for parent in SYSTEM_PARENTS.values()
              if parent[0] in makers and parent[0] not in PROGRAM_TOPS}
    return pairs


def console_index(pairs: Iterable[tuple[str, str]]) -> dict[str, set[tuple[str, str]]]:
    """Normalized system name -> the console sections that spell it.

    nintendo-nes, nes and the NES folder normalize alike, as do
    sega-mastersystem and Sega/Master System.
    """
    from model.systems import norm_system_id

    index: dict[str, set[tuple[str, str]]] = {}
    for mfr, console in pairs:
        spelled = console.lower().replace(" ", "-")
        for key in {norm_system_id(f"{manufacturer_slug(mfr)}-{spelled}"), norm_system_id(spelled)}:
            index.setdefault(key, set()).add((mfr, console))
    return index


def spelled_section(
    sys_id: str, index: Mapping[str, set[tuple[str, str]]],
) -> tuple[str, str] | None:
    """The one section of ``index`` the id spells, or None.

    Of two sections spelled alike (Atari and Camputers both file a Lynx),
    the one under the maker the id names is kept. Two left is no answer.
    """
    from model.systems import norm_system_id

    places = index.get(norm_system_id(sys_id), set())
    if len(places) > 1:
        places = {
            (mfr, console) for mfr, console in places
            if sys_id.lower().startswith(manufacturer_slug(mfr) + "-")
        }
    return next(iter(places)) if len(places) == 1 else None


def own_section_in(sys_id: str, sections: ConsoleSections) -> tuple[str, str] | None:
    """The console section of ``sections`` that is this id's own, or None.

    The section the id spells (spelled_section), unless it files a
    program's copies.
    """
    section = spelled_section(sys_id, sections.index)
    if section is None:
        return None
    mfr, console = section
    # A folder under a program's top, named like its own page (Dinothawr) or
    # like an emulator holds a program's files, not a system's.
    if (
        mfr in PROGRAM_TOPS
        or console.casefold() == mfr.casefold()
        or heading_name(mfr, console, sections.labels).casefold() in sections.programs
    ):
        return None
    return mfr, console


def heading_name(
    mfr: str, console: str, labels: Mapping[tuple[str, str], str] = SECTION_LABELS,
) -> str:
    """A console heading read out of its page: the maker in front, unless
    the heading already starts with it or the page is a game publisher's,
    headed with its label (``labels``) or its folder."""
    from model.composition import GAME_DATA_TOPS

    if mfr in GAME_DATA_TOPS:
        return labels.get((mfr, console), console)
    if console.casefold().startswith(mfr.split()[0].casefold()):
        return console
    return f"{mfr} {console}"


# Of the program tops, the one whose headings never name a system, even read
# whole. An Arcade heading can (Namco System 246), an Other one cannot.
_NAMELESS_TOPS = frozenset({"Other"})


def section_without_boards_in(
    sys_id: str, sections: ConsoleSections,
) -> tuple[str, str] | None:
    """The console section a system id leads to among ``sections`` before
    arcade boards, as (manufacturer slug, console): what the folders and the
    reviewed parents give."""
    own = own_section_in(sys_id, sections)
    if own is not None:
        return manufacturer_slug(own[0]), own[1]
    parent = SYSTEM_PARENTS.get(sys_id)
    if parent is not None and parent in sections.pairs:
        return manufacturer_slug(parent[0]), parent[1]
    try:
        name = system_name_in(sys_id, sections)
    except KeyError:
        return None
    places = sections.by_name.get(name.casefold(), set())
    if len(places) != 1:
        return None
    mfr, console = next(iter(places))
    if mfr in _NAMELESS_TOPS or (
        mfr in PROGRAM_TOPS and console.casefold() in sections.programs
    ):
        return None
    return manufacturer_slug(mfr), console


def system_name_in(sys_id: str, sections: ConsoleSections) -> str:
    """The display name of a system id among ``sections``."""
    sys_id = str(sys_id)
    section = own_section_in(sys_id, sections)
    if section is not None:
        return heading_name(*section, sections.labels)
    name = SYSTEM_NAMES.get(sys_id)
    if name is None:
        raise KeyError(
            f"system {sys_id!r} has no console section of its own and no "
            "entry in model.systemtables.SYSTEM_NAMES"
        )
    return name
