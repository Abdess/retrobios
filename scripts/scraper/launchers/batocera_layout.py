"""Which launch code a Batocera tree holds, and where its readers look.

Until Batocera 43 the launch code is configgen, one generator per emulator
under package/batocera/core/batocera-configgen. Since Batocera 44 it is
batocera-launch, a set of Python distributions under python-src. A reader
picks the layout from the file the tree holds, never from a version: a fork
that keeps configgen at a later version is still read as configgen.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from . import batocera, batocera_launch_records
from .batocera import Extraction
from .batocera_configgen import PATHS_MODULE, Configgen, configs_root
from .batocera_launch import LAUNCH, PROJECT, LaunchTree
from .configgen import LauncherShapeError

Read = Callable[[str], str]


@dataclass(frozen=True)
class Layout:
    """One layout of the launch code: the file that marks it, the file
    giving each system its default emulator and core, and its readers."""

    name: str
    marker: str
    defaults: str
    launchers: Callable[[Read], Extraction]
    configs_root: Callable[[Read], dict[str, str]]


CONFIGGEN_LAYOUT = Layout(
    name="configgen",
    marker=PATHS_MODULE,
    defaults="package/batocera/core/batocera-configgen/configs/configgen-defaults.yml",
    launchers=batocera.extract_launchers,
    configs_root=lambda read: configs_root(Configgen(read)),
)

LAUNCH_LAYOUT = Layout(
    name="batocera-launch",
    marker=PROJECT,
    defaults=f"{LAUNCH}/resources/defaults/config.yml",
    launchers=batocera_launch_records.extract_launchers,
    configs_root=lambda read: configs_root(LaunchTree(read)),
)

LAYOUTS = (CONFIGGEN_LAYOUT, LAUNCH_LAYOUT)


def layout_of(holds: Callable[[str], bool]) -> Layout:
    """The layout whose marker file the tree holds.

    A tree holding neither marker, or both, is one no reader knows: it
    raises, a guessed layout would read the wrong launch code.
    """
    found = [layout for layout in LAYOUTS if holds(layout.marker)]
    if len(found) != 1:
        markers = ", ".join(layout.marker for layout in LAYOUTS)
        raise LauncherShapeError(
            f"expected one launch code layout, found {len(found)} (looked for {markers})"
        )
    return found[0]
