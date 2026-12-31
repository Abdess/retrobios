"""Batocera's batocera-launch sources, as the launcher tests read them.

The Python blocks are copied from batocera-44 (a3638a92) and placed at the
lines they hold there, so the source_ref an extraction writes is checked
against the revision itself. A class or function keeps its header and the
statements the readers follow: an ellipsis stands where statements of its
body are left out.
"""

from __future__ import annotations

import tests

from tests.launcherssupport import placed

PYTHON_SRC = "python-src"
LAUNCH = f"{PYTHON_SRC}/batocera-launch"
EMULATORS = f"{LAUNCH}/batocera_launch/emulators"
LIBRETRO = f"{PYTHON_SRC}/batocera-launch-libretro"

# pyproject.toml of each distribution: the tables the readers open.
PROJECTS = {
    f"{LAUNCH}/pyproject.toml": """[project]
name = "batocera-launch"
version = '44.0'

[project.scripts]
batocera-launch = "batocera_launch.cli.main:main"

[project.entry-points."batocera_launch.emulators"]
lexaloffle = 'batocera_launch.emulators.lexaloffle:Lexaloffle'
sh = 'batocera_launch.emulators.sh:Sh'

amiberry = 'batocera_launch.emulators.amiberry:Amiberry'
duckstation = 'batocera_launch.emulators.duckstation:Duckstation'
duckstation-legacy = 'batocera_launch.emulators.duckstation:Duckstation'
dxx-rebirth = 'batocera_launch.emulators.dxx_rebirth:DXXRebirth'
fsuae = 'batocera_launch.emulators.fsuae:Fsuae'
gsplus = 'batocera_launch.emulators.gsplus:GSplus'
hatari = 'batocera_launch.emulators.hatari:Hatari'
melonds = 'batocera_launch.emulators.melonds:MelonDS'
openmsx = 'batocera_launch.emulators.openmsx:Openmsx'
shadps4 = 'batocera_launch.emulators.shadps4:Shadps4'
x16emu = 'batocera_launch.emulators.x16emu:X16emu'
xemu = 'batocera_launch.emulators.xemu:Xemu'
xroar = 'batocera_launch.emulators.xroar:Xroar'

[project.entry-points."batocera_launch.plugins"]
flatpak = 'batocera_launch.plugins.flatpak:FlatpakPlugin'

[build-system]
requires = ["hatchling"]
""",
    f"{PYTHON_SRC}/batocera-launch-flycast/pyproject.toml": """[project]
name = "batocera-launch-flycast"

[project.entry-points."batocera_launch.emulators"]
flycast = 'batocera_launch_flycast:Flycast'

[build-system]
requires = ["hatchling"]
""",
    f"{PYTHON_SRC}/batocera-launch-mupen64plus/pyproject.toml": """[project]
name = "batocera-launch-mupen64plus"

[project.entry-points."batocera_launch.emulators"]
mupen64plus = 'batocera_launch_mupen64plus:Mupen64Plus'

[build-system]
requires = ["hatchling"]
""",
    f"{PYTHON_SRC}/batocera-launch-mame/pyproject.toml": """[project]
name = "batocera-launch-mame"

[project.entry-points."batocera_launch.emulators"]
mame = 'batocera_launch_mame:MAME'

[project.entry-points."batocera_launch.plugins"]
mame-rotation = 'batocera_launch_mame.rotation:MameRotationPlugin'
""",
    f"{PYTHON_SRC}/batocera-launch-xemu-chihiro/pyproject.toml": """[project]
name = "batocera-launch-xemu-chihiro"

[project.entry-points."batocera_launch.emulators"]
xemu-chihiro = 'batocera_launch_xemu_chihiro:XemuChihiro'

[build-system]
requires = ["hatchling"]
""",
    f"{LIBRETRO}/pyproject.toml": """[project]
name = "batocera-launch-libretro"

[project.entry-points."batocera_launch.emulators"]
libretro = 'batocera_launch_libretro:Libretro'

[project.entry-points."batocera_launch_libretro.cores"]
81 = 'batocera_launch_libretro.cores.zx81:ZX81'
neocd = 'batocera_launch_libretro.cores.neocd:Neocd'
o2em = 'batocera_launch_libretro.cores.o2em:O2em'

[build-system]
requires = ["hatchling"]
""",
}

# The info file a package registers for its emulator, cut to the systems
# EmulationStation starts it for.
INFO_FILES = {
    "package/batocera/emulators/xemu-chihiro/xemu-chihiro.emulator.yml": "systems:\n  - chihiro\n",
}

BLOCKS: dict[str, dict[int, str]] = {
    "python-src/python-batocera-common/batocera_common/paths.py": {
        21: """from __future__ import annotations""",
        23: """from pathlib import Path
from typing import TYPE_CHECKING, Final""",
        26: """...""",
        30: """BATOCERA_SHARE_DIR: Final = Path('/usr/share/batocera')
USERDATA: Final = Path('/userdata')""",
        33: """HOME: Final = USERDATA / 'system'
CONFIGS: Final = HOME / 'configs'
SAVES: Final = USERDATA / 'saves'
SCREENSHOTS: Final = USERDATA / 'screenshots'
RECORDINGS: Final = USERDATA / 'recordings'
BIOS: Final = USERDATA / 'bios'
OVERLAYS: Final = USERDATA / 'overlays'
CACHE: Final = HOME / 'cache'
ROMS: Final = USERDATA / 'roms'
CHEATS: Final = USERDATA / 'cheats'
LOGS: Final = HOME / 'logs'
BATOCERA_CONF: Final = HOME / 'batocera.conf'""",
        46: """SQUASHFS_DIR: Final = Path('/var/run/squashfs')
ROM_OVERLAY_DIR: Final = Path('/var/run/overlays')""",
        49: """SYSCONFIG: Final = BATOCERA_SHARE_DIR / 'sysconfigs' / 'batocera.conf'""",
        52: """...""",
    },
    "python-src/batocera-launch/batocera_launch/paths.py": {
        21: """from __future__ import annotations""",
        23: """from pathlib import Path
from typing import Final""",
        26: """from batocera_common.paths import BATOCERA_SHARE_DIR, CONFIGS, HOME, USERDATA""",
        28: """...""",
        57: """USER_DECORATIONS: Final = USERDATA / 'decorations'
...""",
    },
    "python-src/batocera-launch/batocera_launch/__init__.py": {
        21: """from __future__ import annotations""",
        23: """import lazy_loader""",
        30: """# DO NOT add imports to this module. Update the `__init__.pyi` file instead.
__getattr__, __dir__, __all__ = lazy_loader.attach_stub(__name__, __file__)""",
    },
    "python-src/batocera-launch/batocera_launch/__init__.pyi": {
        1: """...""",
        45: """from .emulator import Emulator as Emulator
...""",
        58: """from .special_decorations_mixin import SpecialDecorationsMixin as SpecialDecorationsMixin
...""",
    },
    "python-src/batocera-launch/batocera_launch/emulator.py": {
        21: """...""",
        38: """from batocera_common.paths import BIOS, CONFIGS, ROMS, SAVES""",
        40: """...""",
        102: """@cached_dataclass
class Emulator(AbstractAsyncContextManager['Emulator', bool | None], ABC):
    ...""",
        238: """    @cached_property
    def roms_dir(self) -> Path:
        return ROMS / self.system""",
        242: """    @cached_property
    def bios_dir(self) -> Path:
        return BIOS / self.system""",
        246: """    @cached_property
    def config_dir(self) -> Path:
        return CONFIGS / self.name""",
        250: """    @cached_property
    def saves_dir(self) -> Path:
        ...""",
        254: """    ...""",
    },
    "python-src/batocera-launch/batocera_launch/special_decorations_mixin.py": {
        21: """from __future__ import annotations""",
        23: """from batocera_common.dataclasses import cached_dataclass, cached_property""",
        25: """from .config.decoration_id import get_decoration_id
from .emulator import Emulator""",
        29: """@cached_dataclass
class SpecialDecorationsMixin(Emulator):
    ...""",
    },
    "python-src/batocera-launch/batocera_launch/emulators/duckstation.py": {
        21: """from __future__ import annotations""",
        23: """from os import environ
from pathlib import Path
from typing import TYPE_CHECKING, Final""",
        27: """from batocera_common.configparser import CaseSensitiveConfigParser
from batocera_common.dataclasses import cached_dataclass, cached_property
from batocera_common.paths import BIOS, CACHE, CHEATS, CONFIGS, ROMS, SAVES, SCREENSHOTS
from batocera_launch import BatoceraException, Command, Emulator, HotkeysContext""",
        32: """...""",
        35: """_LEGACY_CORE: Final = 'duckstation-legacy'""",
        37: """...""",
        53: """_BIOS_LISTS: Final[Mapping[str, Sequence[str]]] = {
    'NTSCU': ['scph101.bin', 'scph1001.bin', 'scph5501.bin', 'scph7001.bin', 'scph7501.bin'],
    'PAL': [
        'scph1002.bin',
        'scph5502.bin',
        'scph5552.bin',
        'scph7002.bin',
        'scph7502.bin',
        'scph9002.bin',
        'scph102a.bin',
        'scph102b.bin',
    ],
    'NTSCJ': [
        'scph100.bin',
        'scph1000.bin',
        'scph3000.bin',
        'scph3500.bin',
        'scph5500.bin',
        'scph7000.bin',
        'scph7003.bin',
    ],
    'Uni': ['psxonpsp660.bin', 'ps1_rom.bin'],
}""",
        77: """_BIOS_REGION_KEYS: Final = {'NTSCU': 'PathNTSCU', 'PAL': 'PathPAL', 'NTSCJ': 'PathNTSCJ'}""",
        79: """...""",
        158: """def _find_bios() -> dict[str, str]:
    try:
        files_lower = {file.name.lower(): file.name for file in BIOS.iterdir()}
    except OSError as e:
        raise BatoceraException(f'Unable to read BIOS directory: {BIOS}') from e""",
        164: """    found: dict[str, str] = {}""",
        166: """    for region, bios_list in _BIOS_LISTS.items():
        for bios in bios_list:
            if bios.lower() in files_lower:
                found[region] = files_lower[bios.lower()]
                break""",
        172: """    return found""",
        175: """@cached_dataclass
class Duckstation(Emulator):
    ...""",
        202: """    @property
    def _legacy(self) -> bool:
        return self.core == _LEGACY_CORE""",
        206: """    def _write_settings(self) -> None:
        ...""",
        278: """        ## [BIOS]
        settings.set('BIOS', 'SearchDirectory', str(BIOS))
        settings.set('BIOS', 'PatchFastBoot', self.config.get('duckstation_PatchFastBoot', 'false'))""",
        282: """        found_bios = _find_bios()
        if self._legacy:
            # the legacy core knows nothing about a universal BIOS
            found_bios.pop('Uni', None)""",
        287: """        if not found_bios:
            raise BatoceraException('No PSX1 BIOS found')""",
        290: """        if uni_bios := found_bios.get('Uni'):
            for key in _BIOS_REGION_KEYS.values():
                settings.set('BIOS', key, uni_bios)
        else:
            for region, bios in found_bios.items():
                settings.set('BIOS', _BIOS_REGION_KEYS[region], bios)""",
        298: """        ...""",
        480: """    ...""",
    },
    "python-src/batocera-launch/batocera_launch/emulators/hatari.py": {
        21: """from __future__ import annotations""",
        23: """import logging
from typing import TYPE_CHECKING, Final""",
        26: """from batocera_common.configparser import CaseSensitiveConfigParser
from batocera_common.dataclasses import cached_dataclass, cached_property
from batocera_common.paths import BIOS
from batocera_launch import BatoceraException, Command, Emulator, HotkeysContext""",
        31: """...""",
        36: """_MODEL_MAPPING: Final = {
    '520st_auto': ('st', 'auto'),
    '520st_100': ('st', '100'),
    '520st_102': ('st', '102'),
    '520st_104': ('st', '104'),
    '520st_etos256': ('st', 'etos256'),
    '1040ste_auto': ('ste', 'auto'),
    '1040ste_106': ('ste', '106'),
    '1040ste_162': ('ste', '162'),
    '1040ste_etos256': ('ste', 'etos256'),
    'megaste_auto': ('megaste', 'auto'),
    'megaste_205': ('megaste', '205'),
    'megaste_206': ('megaste', '206'),
    'megaste_etos256': ('megaste', 'etos256'),
    'tt_auto': ('tt', 'auto'),
    'tt_306': ('tt', '306'),
    'tt_etos512': ('tt', 'etos512'),
    'falcon_auto': ('falcon', 'auto'),
    'falcon_400': ('falcon', '400'),
    'falcon_402': ('falcon', '402'),
    'falcon_404': ('falcon', '404'),
    'falcon_etos512': ('falcon', 'etos512'),
}""",
        60: """# all languages by preference, when value is "auto"
_ALL_LANGUAGES: Final = ('us', 'uk', 'de', 'es', 'fr', 'it', 'nl', 'ru', 'se', '')""",
        63: """# machine bioses by prefered orders, when value is "auto"
_ALL_MACHINES_BIOS: Final = {
    'st': ('etos256', '104', '102', '100'),
    'ste': ('etos256', '162', '106'),
    'megaste': ('etos256', '206', '205'),
    'tt': ('etos512', '306'),
    'falcon': ('etos512', '404', '402', '400'),
}
...""",
        74: """def _find_best_tos(bios_dir: Path, machine: str, tos_version: str, language: str, /) -> Path:
    if machine not in _ALL_MACHINES_BIOS:
        raise BatoceraException(f'No bios found for machine {machine}')""",
        78: """    tos_versions = [tos_version] if tos_version != 'auto' else []
    tos_versions.extend(_ALL_MACHINES_BIOS[machine])""",
        81: """    for version in tos_versions:
        languages = [language] if language != 'auto' else []
        languages.extend(_ALL_LANGUAGES)
        for lang in languages:
            bios_version = version if 'etos' in version else f'tos{version}'
            tos_path = bios_dir / f'{bios_version}{lang}.img'
            if tos_path.exists():
                _logger.debug('tos filename: %s', tos_path.name)
                return tos_path
            _logger.debug('tos filename %s not found', tos_path.name)""",
        92: """    raise BatoceraException(f'No bios found for machine {machine}')""",
        95: """@cached_dataclass
class Hatari(Emulator):
    ...""",
        104: """    async def configure(self) -> Command:
        # Machine can be st (default), ste, megaste, tt, falcon
        # st should use TOS 1.00 to TOS 1.04 (tos100 / tos102 / tos104 / emutos192k)
        # ste should use TOS 1.06 at least (tos106 / tos162 / tos206 / emutos192K)
        # megaste should use TOS 2.XX series (tos206 / emutos256k)
        # tt should use tos 3.XX / emutos512k
        # falcon should use tos 4.XX / emutos512k

        machine, tos_version = _MODEL_MAPPING.get(self.config.get_str('model', 'none'), ('st', 'auto'))
        tos_lang = self.config.get_str('language', 'us')""",
        115: """        args: list[str | Path] = [
            'hatari',
            # Start emulator fullscreen
            '--fullscreen',
            '--machine',
            machine,
            '--tos',
            _find_best_tos(BIOS, machine, tos_version, tos_lang),
            # RAM (ST Ram) options (0 for 512k, 1 for 1MB)
            '--memsize',
            self.config.get_str('ram', '0'),
        ]""",
        128: """        ...""",
    },
    "python-src/batocera-launch/batocera_launch/emulators/xemu.py": {
        21: """from __future__ import annotations""",
        23: """import logging
import shutil
from pathlib import Path
from typing import Final""",
        28: """from batocera_common.configparser import CaseSensitiveConfigParser
from batocera_common.dataclasses import cached_dataclass, cached_property
from batocera_common.paths import CONFIGS, SAVES
from batocera_common.vulkan import get_vulkan_info
from batocera_launch import Command, Emulator, HotkeysContext""",
        34: """...""",
        40: """@cached_dataclass
class Xemu(Emulator):
    ...""",
        61: """    async def configure(self) -> Command:
        ...""",
        93: """        ini_config.set('sys.files', 'flashrom_path', '"/userdata/bios/Complex_4627.bin"')""",
        95: """        ini_config.set('sys.files', 'bootrom_path', '"/userdata/bios/mcpx_1.0.bin"')
        ...""",
    },
    "python-src/batocera-launch/batocera_launch/emulators/melonds.py": {
        21: """from __future__ import annotations""",
        23: """from typing import TYPE_CHECKING, Any, Final, cast""",
        25: """import toml""",
        27: """from batocera_common.dataclasses import cached_dataclass, cached_property
from batocera_common.paths import BIOS, CHEATS, CONFIGS, ROMS, SAVES
from batocera_launch import Command, Controller, Emulator, HotkeysContext, configure_windows, find_screen""",
        31: """...""",
        63: """@cached_dataclass
class MelonDS(Emulator):
    ...""",
        78: """    async def configure(self) -> Command:
        ...""",
        90: """        base_config: dict[str, Any] = {
            'MouseHide': False,
            'LastBIOSFolder': str(BIOS),
            'PauseLostFocus': False,
            'LastROMFolder': str(_MELONDS_ROMS),
            'MouseHideSeconds': 5,
            'DS': {
                'FirmwarePath': str(BIOS / 'firmware.bin'),
                'BIOS7Path': str(BIOS / 'bios7.bin'),
                'BIOS9Path': str(BIOS / 'bios9.bin'),
            },
            'DLDI': {
                'FolderPath': str(_MELONDS_SAVES),
                'ImagePath': 'dldi.bin',
                'Enable': True,
            },
            'DSi': {
                'FullBIOSBoot': False,
                'FirmwarePath': str(BIOS / 'dsi_firmware.bin'),
                'BIOS9Path': str(BIOS / 'dsi_bios9.bin'),
                'BIOS7Path': str(BIOS / 'dsi_bios7.bin'),
                'NANDPath': str(BIOS / 'dsi_nand.bin'),
                'SD': {
                    'FolderPath': str(_MELONDS_SAVES),
                    'ImagePath': 'dsisd.bin',
                    'Enable': True,
                },
            },
            'Emu': {
                'DirectBoot': True,
                'ExternalBIOSEnable': True,
            },
            'Instance0': {
                'SaveFilePath': str(_MELONDS_SAVES),
                'SavestatePath': str(_MELONDS_SAVES),
                'CheatFilePath': str(_MELONDS_CHEATS),
                'EnableCheats': False,
                'Joystick': {},
                'Firmware': {
                    'MAC': '',
                    'BirthdayDay': 1,
                    'BirthdayMonth': 1,
                    'Language': 1,
                    'Message': '',
                    'OverrideSettings': True,
                },
                'Window0': {
                    'ScreenRotation': 0,
                    'ScreenSwap': False,
                    'ScreenLayout': 0,
                    'ScreenSizing': 0,
                    'IntegerScaling': False,
                    'ShowOSD': False,
                },
                'Window1': {
                    'Enabled': False,
                    'ScreenRotation': 0,
                    'ScreenSwap': False,
                    'ScreenLayout': 0,
                    'ScreenSizing': 5,
                    'IntegerScaling': False,
                },
            },
            '3D': {
                'Renderer': 1,
                'GL': {
                    'ScaleFactor': 5,
                    'BetterPolygons': False,
                },
            },
            'Screen': {
                'VSync': False,
                'UseGL': False,
            },
        }""",
        169: """        ...""",
        197: """        # Console
        base_config['Emu']['ConsoleType'] = self.config.get_int('melonds_console', 0)""",
        201: """        ...""",
    },
    "python-src/batocera-launch/batocera_launch/emulators/x16emu.py": {
        21: """from __future__ import annotations""",
        23: """from typing import TYPE_CHECKING""",
        25: """from batocera_common.dataclasses import cached_dataclass, cached_property
from batocera_common.paths import BIOS, CONFIGS
from batocera_launch import Command, Emulator, HotkeysContext""",
        29: """...""",
        33: """@cached_dataclass
class X16emu(Emulator):
    ...""",
        48: """    async def configure(self) -> Command:
        ...
        args: list[str | Path] = [
            'x16emu',
            '-rom',
            BIOS / 'commanderx16' / 'rom.bin',
            '-fsroot',
            rom_dir,
            '-ram',
            '2048',
            '-rtc',
        ]""",
        61: """        ...""",
    },
    "python-src/batocera-launch/batocera_launch/emulators/gsplus.py": {
        21: """from __future__ import annotations""",
        23: """from typing import TYPE_CHECKING, Final""",
        25: """from batocera_common.dataclasses import cached_dataclass, cached_property
from batocera_common.key_value_config import KeyValueConfig
from batocera_common.paths import BIOS, CONFIGS
from batocera_launch import Command, Emulator, HotkeysContext""",
        30: """...""",
        108: """@cached_dataclass
class GSplus(Emulator):
    ...""",
        128: """    async def configure(self) -> Command:
        ...""",
        148: """        config['g_cfg_rom_path'] = str(BIOS / self.config.get_str('gsplus_bios_filename', 'ROM.03'))
        ...""",
    },
    "python-src/batocera-launch/batocera_launch/emulators/lexaloffle.py": {
        21: """from __future__ import annotations""",
        23: """import os
from typing import TYPE_CHECKING, Final, NamedTuple""",
        26: """from batocera_common.dataclasses import cached_dataclass, cached_property
from batocera_common.paths import BIOS, HOME, ROMS, SCREENSHOTS""",
        29: """from ..command import Command
from ..emulator import Emulator
from ..exceptions import BatoceraException""",
        33: """...""",
        39: """class _LexalofflePaths(NamedTuple):
    ld_lib: Path
    binary: Path
    controllers: Path
    root: Path""",
        46: """_SYSTEMS: Final = {
    'pico8': _LexalofflePaths(
        BIOS / 'pico-8',
        BIOS / 'pico-8' / 'pico8',
        HOME / '.lexaloffle' / 'pico-8' / 'sdl_controllers.txt',
        ROMS / 'pico8',
    ),
    'voxatron': _LexalofflePaths(
        BIOS / 'voxatron',
        BIOS / 'voxatron' / 'vox',
        HOME / '.lexaloffle' / 'Voxatron' / 'sdl_controllers.txt',
        ROMS / 'voxatron',
    ),
}""",
        62: """@cached_dataclass
class Lexaloffle(Emulator):
    ...""",
        79: """    async def configure(self) -> Command:
        if (paths := _SYSTEMS.get(self.system)) is None:
            raise BatoceraException(f'The Lexaloffle generator has been called for an unknown system: {self.system}.')""",
        83: """        if not paths.binary.exists():
            raise BatoceraException(f'Lexaloffle official binary not found at {paths.binary}')""",
        86: """        if not os.access(paths.binary, os.X_OK):
            raise BatoceraException(f'{paths.binary} is not set as executable')""",
        89: """        args: list[str | Path] = [
            paths.binary,
            '-desktop',
            SCREENSHOTS,
            '-windowed',
            '0',
            '-show_fps',
            '1' if self.config.show_fps else '0',
        ]""",
        99: """        ...""",
        114: """        ld_library_path: str | Path = paths.ld_lib
        if existing_library_path := os.environ.get('LD_LIBRARY_PATH'):
            ld_library_path = f'{paths.ld_lib}:{existing_library_path}'""",
        118: """        return Command(
            args,
            env={
                'SDL_AUDIODRIVER': 'alsa',
                'LD_LIBRARY_PATH': ld_library_path,
            },
        )""",
    },
    "python-src/batocera-launch/batocera_launch/emulators/fsuae.py": {
        21: """from __future__ import annotations""",
        29: """from batocera_common.dataclasses import cached_dataclass, cached_property
from batocera_common.paths import BIOS, CONFIGS, SAVES
from batocera_launch import Command, Emulator, HotkeysContext""",
        35: """FSUAE_CONFIG_DIR: Final = CONFIGS / 'fs-uae'
FSUAE_BIOS_DIR: Final = BIOS / 'amiga'""",
        118: """@cached_dataclass
class Fsuae(Emulator):
    ...""",
        169: """    async def configure(self) -> Command:
        ...""",
        172: """        args: list[str | Path] = [
            '/usr/bin/fs-uae',
            '--fullscreen',
            f'--amiga-model={self.core}',
            f'--base_dir={FSUAE_CONFIG_DIR!s}',
            f'--kickstarts_dir={FSUAE_BIOS_DIR!s}',
            f'--save_states_dir={FSUAE_SAVES / self.core / _file_prefix(self.rom)}',
            '--zoom=auto',
            f'--bezel={0 if self.config.get_str("bezel") == "none" else 1}',
            '--theme=fsemu-classic',
        ]""",
        183: """        ...""",
    },
    "python-src/batocera-launch/batocera_launch/emulators/amiberry.py": {
        21: """from __future__ import annotations""",
        23: """import logging
import zipfile
from pathlib import Path
from typing import Final""",
        28: """from batocera_common.dataclasses import cached_dataclass, cached_property
from batocera_common.key_value_config import KeyValueConfig
from batocera_common.paths import BIOS, CONFIGS, LOGS, SAVES, SCREENSHOTS
from batocera_launch import (
    BatoceraException,
    Command,
    Controller,
    Emulator,
    HotkeysContext,
    Input,
    LibretroConfig,
)""",
        41: """...""",
        194: """@cached_dataclass
class Amiberry(Emulator):
    ...""",
        203: """    @cached_property
    def bios_dir(self) -> Path:
        return BIOS / 'amiga'""",
        207: """    ...""",
        345: """    async def configure(self) -> Command:
        ...""",
        360: """        amiberryconf['rom_path'] = self.bios_dir
        ...""",
    },
    "python-src/batocera-launch/batocera_launch/emulators/shadps4.py": {
        21: """from __future__ import annotations""",
        23: """import json
import logging
from pathlib import Path
from typing import Any, Final""",
        28: """from batocera_common.dataclasses import cached_dataclass, cached_property
from batocera_common.paths import CONFIGS, ROMS
from batocera_common.vulkan import get_vulkan_info
from batocera_launch import BatoceraException, Command, Emulator, HotkeysContext
from batocera_launch.paths import configure_emulator""",
        34: """...""",
        137: """@cached_dataclass
class Shadps4(Emulator):
    ...""",
        148: """    @cached_property
    def config_dir(self) -> Path:
        return CONFIGS / 'shadPS4'""",
        152: """    ...""",
        156: """    async def configure(self) -> Command:
        ...""",
        233: """        if configure_emulator(self.rom):
            return Command(
                ['/usr/bin/shadPS4QtLauncher'],
                env={'SDL_JOYSTICK_HIDAPI': '0', 'XDG_DATA_HOME': CONFIGS},
            )""",
        239: """        ...""",
        246: """        return Command(
            ['/usr/bin/shadps4', '--game', eboot_path, '--fullscreen', 'true'],
            env={'SDL_JOYSTICK_HIDAPI': '0', 'XDG_DATA_HOME': CONFIGS},
        )""",
    },
    "python-src/batocera-launch/batocera_launch/emulators/openmsx.py": {
        21: """from __future__ import annotations""",
        23: """import logging
import re
import shutil
import xml.dom.minidom as minidom
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Final, cast""",
        32: """from batocera_common.dataclasses import cached_dataclass, cached_property
from batocera_common.paths import CONFIGS, SCREENSHOTS
from batocera_launch import Command, Emulator, HotkeysContext""",
        36: """...""",
        50: """@cached_dataclass
class Openmsx(Emulator):
    ...""",
        67: """    async def configure(self) -> Command:
        ...""",
        101: r"""        with settings_tcl.open('w') as file:
            file.write('filepool add -path /userdata/bios/Machines -types system_rom -position 1\n')
            file.write('filepool add -path /userdata/bios/openmsx -types system_rom -position 2\n')

            # simplify the rom name for the savestate name: drop bracketed/parenthesised tags
            save_name = re.sub(r'\([^)]*\)', '', self.rom.stem)
            save_name = re.sub(r'\[[^]]*\]', '', save_name)
            file.write('\n# -= Save state =-\n')
            file.write(f'savestate "{save_name}"\n')

            file.write('\n# -= Screenshots =-\n')
            file.write(
                'bind F5 {screenshot [utils::get_next_numbered_filename '
                '/userdata/screenshots/openmsx "[guess_title] " ".png"]}\n'
            )

            file.write('\n# -= Controller config =-\n')
            for nplayer, pad in enumerate(self.controllers[:2], start=1):
                if nplayer == 1:
                    file.write('plug joyporta joystick1\n')
                    file.write('dict set joystick1_config LEFT {-axis0 L_hat0}\n')
                    file.write('dict set joystick1_config RIGHT {+axis0 R_hat0}\n')
                    file.write('dict set joystick1_config UP {-axis1 U_hat0}\n')
                    file.write('dict set joystick1_config DOWN {+axis1 D_hat0}\n')
                if nplayer == 2:
                    file.write('plug joyportb joystick2\n')
                    file.write('dict set joystick2_config LEFT {-axis0 L_hat0}\n')
                    file.write('dict set joystick2_config RIGHT {+axis0 R_hat0}\n')
                    file.write('dict set joystick2_config UP {-axis1 U_hat0}\n')
                    file.write('dict set joystick2_config DOWN {+axis1 D_hat0}\n')

                for input_ in pad.inputs.values():
                    # row 6 bits 6/7 are F2/F3 on an msx but enter/left on the svi
                    if input_.name in ('y', 'x') and self.system != 'spectravideo':
                        mask = '0x40' if input_.name == 'y' else '0x80'
                        file.write(f'bind "joy{nplayer} button{input_.id} down" "keymatrixdown 6 {mask}"\n')
                        file.write(f'bind "joy{nplayer} button{input_.id} up" "keymatrixup 6 {mask}"\n')
                    if input_.name == 'pagedown':
                        file.write(f'bind "joy{nplayer} button{input_.id} up" "set fastforward off"\n')
                        file.write(f'bind "joy{nplayer} button{input_.id} down" "set fastforward on"\n')
                    if input_.name == 'select':
                        file.write(f'bind "joy{nplayer} button{input_.id} down" "toggle pause"\n')
                    if input_.name == 'start':
                        file.write(f'bind "joy{nplayer} button{input_.id} down" "main_menu_toggle"\n')
                    if input_.name == 'l3':
                        file.write(f'bind "joy{nplayer} button{input_.id} down" "toggle_osd_keyboard"\n')
                    if input_.name == 'r3':
                        file.write(f'bind "joy{nplayer} button{input_.id} down" "toggle console"\n')""",
        150: """        ...""",
    },
    "python-src/batocera-launch/batocera_launch/emulators/xroar.py": {
        21: """from __future__ import annotations""",
        23: """import logging
from pathlib import Path
from typing import Final""",
        27: """from batocera_common.asyncio import run
from batocera_common.dataclasses import cached_dataclass, cached_property
from batocera_common.paths import BIOS
from batocera_launch import Command, Emulator, HotkeysContext""",
        32: """...""",
        39: """@cached_dataclass
class Xroar(Emulator):
    ...""",
        58: """    async def configure(self) -> Command:
        ...""",
        63: """        lines = [
            f'rompath {BIOS / "xroar"}',
            f'default-machine {self.config.get_str("xroar_machine", default_machine)}',
            'ao-volume 100',
        ]""",
        69: """        ...""",
        83: r"""        conf_file.write_text('\n'.join(lines) + '\n')""",
        85: """        ...""",
    },
    "python-src/batocera-launch-flycast/batocera_launch_flycast/emulator.py": {
        21: """from __future__ import annotations""",
        23: """from importlib import resources
from shutil import copyfile
from typing import TYPE_CHECKING, Final""",
        27: """from batocera_common.configparser import CaseSensitiveConfigParser
from batocera_common.dataclasses import cached_dataclass, cached_property
from batocera_common.paths import BIOS, CONFIGS, SAVES
from batocera_launch import (
    Command,
    Emulator,
    HotkeysContext,
    precalibrate_reicast_guns,
)""",
        37: """from .controllers import generate_controller_config, generate_keyboard_config""",
        39: """...""",
        45: """@cached_dataclass
class Flycast(Emulator):
    ...""",
        63: """    @cached_property
    def bios_dir(self) -> Path:
        return BIOS / 'dc'""",
        67: """    ...""",
        86: """    async def configure(self) -> Command:
        ...""",
        242: """        # Here is the trick to make flycast find files :
        # emu.cfg is in $XDG_CONFIG_DIRS or $XDG_CONFIG_HOME.
        # VMU will be in $XDG_DATA_HOME / $FLYCAST_DATADIR because it needs rw access -> /userdata/saves/dreamcast
        # $FLYCAST_BIOS_PATH is where Flaycast should find the bios files
        # controller cfg files are set with an absolute path, so no worry
        return Command(
            ['/usr/bin/flycast', self.rom],
            {
                'XDG_CONFIG_HOME': CONFIGS,
                'XDG_CONFIG_DIRS': CONFIGS,
                'XDG_DATA_HOME': self.saves_dir.parent,
                'FLYCAST_DATADIR': self.saves_dir.parent,
                'FLYCAST_BIOS_PATH': self.bios_dir,
                'SDL_JOYSTICK_HIDAPI': '0',
            },
        )""",
    },
    "python-src/batocera-launch-mupen64plus/batocera_launch_mupen64plus/emulator.py": {
        21: """from __future__ import annotations""",
        23: """from os import environ
from typing import TYPE_CHECKING""",
        26: """from batocera_common.configparser import CaseSensitiveConfigParser
from batocera_common.dataclasses import cached_dataclass, cached_property
from batocera_common.paths import BIOS, CONFIGS, SAVES, SCREENSHOTS
from batocera_launch import Command, Emulator, HotkeysContext""",
        31: """from .controllers import Mupen64PlusControllersMixin""",
        33: """...""",
        52: """@cached_dataclass
class Mupen64Plus(Mupen64PlusControllersMixin, Emulator):
    ...""",
        129: """    def _set_mupen_config(self, ini_config: CaseSensitiveConfigParser, /) -> None:
        # Hotkeys
        ...""",
        317: """        # Filename of the 64DD IPL ROM
        if self.system == 'n64dd':
            ini_config.set('64DD', 'IPL-ROM', str(BIOS / '64DD_IPL.bin'))
        else:
            ini_config.set('64DD', 'IPL-ROM', '')
        ...""",
    },
    "python-src/batocera-launch-mame/batocera_launch_mame/emulator.py": {
        21: """from __future__ import annotations""",
        23: """import logging
import shutil
from pathlib import Path
from typing import Final""",
        28: """from batocera_common.dataclasses import cached_dataclass
from batocera_common.paths import BIOS, CONFIGS, ROMS, SAVES, SCREENSHOTS
from batocera_launch import Command
from batocera_launch.paths import USER_DECORATIONS
from batocera_launch_mame_common import MessSystemInfo, get_autorun_command, precalibrate_mame_guns
from batocera_launch_mame_common.paths import MAME_BIN_DIR""",
        35: """from .base import MAMEBase
from .bezels import MAMEBezels
from .controllers import MAMEControllers""",
        39: """...""",
        41: """_SOFT_DIR: Final = Path('/var/run/mame_software')
_HASH_DIR: Final = _SOFT_DIR / 'hash'
_SUBDIR_SOFT_LIST: Final = ['mac_hdd', 'bbc_hdd', 'cdi', 'archimedes_hdd', 'fmtowns_cd']""",
        46: """@cached_dataclass
class MAME(MAMEControllers, MAMEBezels, MAMEBase):
    ...""",
        54: """    async def configure(self) -> Command:
        ...""",
        84: """        if mess_system is None:
            args.extend(['-rompath', f'{self.rom.parent};{self.bios_dir};{BIOS}'])
        else:
            if soft_list in _SUBDIR_SOFT_LIST:
                args.extend(['-rompath', f'{self.rom.parent};{self.bios_dir};{BIOS};{self.roms_dir};{_SOFT_DIR}'])
            else:
                args.extend(['-rompath', f'{self.rom.parent};{self.bios_dir};{BIOS};{self.roms_dir}'])""",
        92: """        # Various paths
        args.extend(
            [
                '-bgfx_path',
                MAME_BIN_DIR / 'bgfx',
                '-fontpath',
                MAME_BIN_DIR,
                '-languagepath',
                MAME_BIN_DIR / 'language',
                '-pluginspath',
                f'{MAME_BIN_DIR / "plugins"};{self.saves_dir / "plugins"}',
                '-samplepath',
                self.bios_dir / 'samples',
                '-artpath',
                f'/var/run/mame_artwork/;{MAME_BIN_DIR / "artwork"};{self.bios_dir / "artwork"};{USER_DECORATIONS}',
                # Enable cheats
                '-cheat',
                '-cheatpath',
                self.cheats_dir,
                # MAME saves a lot of stuff, we need to map this on /userdata/saves/mame/<subfolder> for each one
                '-nvram_directory',
                self.saves_dir / 'nvram',
            ]
        )""",
        118: """        ...""",
        135: """        args.extend(
            [
                '-cfg_directory',
                config_path,
                '-input_directory',
                self.saves_dir / 'input',
                '-state_directory',
                self.saves_dir / 'state',
                '-snapshot_directory',
                SCREENSHOTS,
                '-diff_directory',
                self.saves_dir / 'diff',
                '-comment_directory',
                self.saves_dir / 'comments',
                '-homepath',
                self.saves_dir / 'plugins',
                '-ctrlrpath',
                self.config_dir / 'ctrlr',
                '-inipath',
                f'{self.config_dir};{self.config_dir / "ini"}',
                '-crosshairpath',
                self.bios_dir / 'artwork' / 'crosshairs',
                '-joystickprovider',
                'sdljoy',
            ]
        )""",
        162: """        ...""",
        334: """    ...""",
    },
    "python-src/batocera-launch-mame/batocera_launch_mame/base.py": {
        21: """from __future__ import annotations""",
        23: """from typing import TYPE_CHECKING""",
        25: """from batocera_common.dataclasses import cached_dataclass, cached_property
from batocera_launch import Emulator, HotkeysContext, SpecialDecorationsMixin
from batocera_launch_mame_common import (
    MameControlScheme,
    MessSystemInfo,
    load_all_mame_control_mappings,
    load_mame_control_scheme,
)
from batocera_launch_mame_common.paths import MAME_BIN_DIR, MAMEPathsMixin""",
        35: """...""",
        39: """@cached_dataclass
class MAMEBase(MAMEPathsMixin, SpecialDecorationsMixin, Emulator):  # pyright: ignore[reportIncompatibleVariableOverride]
    ...""",
    },
    "python-src/batocera-launch-mame/batocera_launch_mame/controllers.py": {
        21: """...""",
        40: """from .base import MAMEBase""",
        42: """...""",
        70: """@cached_dataclass
class MAMEControllers(MAMEBase):
    ...""",
    },
    "python-src/batocera-launch-mame/batocera_launch_mame/bezels.py": {
        21: """...""",
        36: """from .base import MAMEBase""",
        38: """...""",
        41: """@cached_dataclass
class MAMEBezels(MAMEBase):
    ...""",
    },
    "python-src/batocera-launch-mame-common/batocera_launch_mame_common/paths.py": {
        21: """from __future__ import annotations""",
        23: """from pathlib import Path
from typing import Final""",
        26: """from batocera_common.paths import BIOS, CHEATS, CONFIGS, ROMS, SAVES
from batocera_launch.paths import LAUNCH_DATA_DIR""",
        29: """MAME_BIN_DIR: Final = Path('/usr/bin/mame')
...""",
        33: """class MAMEPathsMixin:
    @property
    def roms_dir(self) -> Path:
        return ROMS / 'mame'""",
        38: """    @property
    def bios_dir(self) -> Path:
        return BIOS / 'mame'""",
        42: """    @property
    def config_dir(self) -> Path:
        return CONFIGS / 'mame'""",
        46: """    @property
    def saves_dir(self) -> Path:
        return SAVES / 'mame'""",
        50: """    @property
    def cheats_dir(self) -> Path:
        return CHEATS / 'mame'""",
    },
    "python-src/batocera-launch-libretro/batocera_launch_libretro/cores/o2em.py": {
        21: """from __future__ import annotations""",
        23: """from typing import TYPE_CHECKING""",
        25: """from batocera_common.dataclasses import cached_dataclass
from batocera_launch_libretro import RACore""",
        28: """...""",
        32: """@cached_dataclass
class O2em(RACore):
    def set_core_options(self, core_options: LibretroConfig, /) -> None:
        # Virtual keyboard transparency
        ...""",
        38: """        # Emulated Hardware
        core_options.set_from_config('o2em_bios', default='g7400.bin' if self.system == 'videopacplus' else 'o2rom.bin')""",
        42: """        ...""",
    },
    "python-src/batocera-launch-libretro/batocera_launch_libretro/cores/neocd.py": {
        21: """from __future__ import annotations""",
        23: """from typing import TYPE_CHECKING""",
        25: """from batocera_common.dataclasses import cached_dataclass
from batocera_launch_libretro import RACore""",
        28: """...""",
        32: """@cached_dataclass
class Neocd(RACore):
    def set_core_options(self, core_options: LibretroConfig, /) -> None:
        # Console region
        ...""",
        38: """        # BIOS Select
        core_options.set_from_config('neocd_bios', 'neocd_bios', default='neocd_z.rom (CDZ)')""",
        42: """        ...""",
    },
    "python-src/batocera-launch-xemu-chihiro/batocera_launch_xemu_chihiro/emulator.py": {
        21: """from __future__ import annotations""",
        23: """import logging
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final""",
        27: """import toml""",
        29: """from batocera_common.dataclasses import cached_dataclass, cached_property
from batocera_common.paths import SCREENSHOTS
from batocera_common.vulkan import get_vulkan_info
from batocera_launch import Command, Controller, Emulator, Gun, HotkeysContext, get_device_info""",
        34: """from .bindings import DEPRECATED, ControlsBuilder""",
        36: """...""",
        60: """def _section(config: dict[str, Any], path: str, /) -> dict[str, Any]:
    for key in path.split('.'):
        config = config.setdefault(key, {})
    return config""",
        66: """@cached_dataclass
class XemuChihiro(Emulator):
    ...""",
        179: """    def _configure_chihiro(self, config: dict[str, Any], /) -> None:
        # the media board flash and the EEPROMs are found next to the BIOS
        roms = _section(config, 'chihiro.roms')
        roms['bios_path'] = str(self.bios_dir / 'chihiro_xbox_bios.bin')
        for key in ('mediaboard_path', 'ic10_path', 'ic11_path', 'pc20_path'):
            roms[key] = ''
        net_firmware = self.bios_dir / 'ver1305.bin'
        roms['net_firmware_path'] = str(net_firmware) if net_firmware.is_file() else ''""",
        188: """        ...""",
        218: """    ...""",
    },
}


def launch_tree(changes: dict[str, str] | None = None) -> dict[str, str]:
    """path -> text of the tree, `changes` replacing or adding files."""
    files = {path: placed(blocks) for path, blocks in BLOCKS.items()}
    return {**files, **PROJECTS, **INFO_FILES, **(changes or {})}
