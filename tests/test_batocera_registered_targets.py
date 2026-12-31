"""Batocera 44 boards build the emulators their packages register.

es_systems.yml names no emulator there: the targets scraper reads the
`*.emulator.yml` and `*.core.yml` files each package registers in its .mk,
and gives a board the names the files of its selected packages offer. The
platform scraper reads its cores from the same registry, and the launch code
the tree holds. The tree below is cut from batocera-44 (a3638a92).
"""

from __future__ import annotations

import tests

import io
import json
import os
import unittest
import urllib.error
from unittest import mock

TAG = "batocera-44"
RAW = f"https://raw.githubusercontent.com/batocera-linux/batocera.linux/{TAG}/"
API = "https://api.github.com/repos/batocera-linux/batocera.linux/"
EMULATORS = "package/batocera/emulators"
ES_SYSTEM = "package/batocera/emulationstation/batocera-es-system"
SYSTEM = "package/batocera/core/batocera-system/Config.in"

PACKAGES = (
    f"{ES_SYSTEM}", f"{EMULATORS}/retroarch/retroarch",
    f"{EMULATORS}/retroarch/libretro/libretro-mame", f"{EMULATORS}/mame",
    f"{EMULATORS}/duckstation-common", f"{EMULATORS}/duckstation",
    f"{EMULATORS}/duckstation-legacy",
)

FILES = {
    "configs/batocera-board.common": "BR2_PACKAGE_BATOCERA_SYSTEM=y\n",
    "configs/batocera-x86_64.board": (
        "include batocera-board.common\n\nBR2_x86_64=y\nBR2_PACKAGE_BATOCERA_TARGET_X86_64=y\n"
    ),
    "configs/batocera-bcm2711.board": (
        "include batocera-board.common\n\nBR2_aarch64=y\nBR2_PACKAGE_BATOCERA_TARGET_BCM2711=y\n"
    ),
    "Config.in": "".join(
        f'source "$BR2_EXTERNAL_BATOCERA_PATH/{path}"\n'
        for path in (SYSTEM, *(f"{package}/Config.in" for package in PACKAGES))
    ),
    SYSTEM: (
        "if BR2_PACKAGE_BATOCERA_TARGET_X86_64\n"
        "\tconfig BR2_PACKAGE_BATOCERA_TARGET_X86_64_ANY\n\tdefault y\nendif\n\n"
        "config BR2_PACKAGE_BATOCERA_SYSTEM\n"
        "\tselect BR2_PACKAGE_BATOCERA_ES_SYSTEM\n"
        "\tselect BR2_PACKAGE_RETROARCH\n"
        "\tselect BR2_PACKAGE_LIBRETRO_MAME\n"
        "\tselect BR2_PACKAGE_MAME\tif BR2_PACKAGE_BATOCERA_TARGET_X86_64_ANY\n"
        "\tselect BR2_PACKAGE_DUCKSTATION\tif BR2_PACKAGE_BATOCERA_TARGET_X86_64_ANY\n"
        "\tselect BR2_PACKAGE_DUCKSTATION_LEGACY\tif !BR2_PACKAGE_BATOCERA_TARGET_X86_64_ANY\n\n"
        "config BR2_TARGET_BATOCERA_IMAGES\n\tstring \"target images\"\n"
        "\tdefault \"x86_64\"\tif BR2_PACKAGE_BATOCERA_TARGET_X86_64\n"
        "\tdefault \"bcm2711\"\tif BR2_PACKAGE_BATOCERA_TARGET_BCM2711\n\n"
        "config BR2_BATOCERA_ARCH\n\tstring\n"
        "\tdefault \"x86_64\" if BR2_PACKAGE_BATOCERA_TARGET_X86_64\n"
    ),
    f"{ES_SYSTEM}/Config.in": "config BR2_PACKAGE_BATOCERA_ES_SYSTEM\n\tbool \"es-system\"\n",
    f"{EMULATORS}/retroarch/retroarch/Config.in": "config BR2_PACKAGE_RETROARCH\n\tbool \"ra\"\n",
    f"{EMULATORS}/retroarch/libretro/libretro-mame/Config.in":
        "config BR2_PACKAGE_LIBRETRO_MAME\n\tbool \"lr-mame\"\n",
    f"{EMULATORS}/mame/Config.in": "config BR2_PACKAGE_MAME\n\tbool \"mame\"\n",
    f"{EMULATORS}/duckstation-common/Config.in":
        "config BR2_PACKAGE_DUCKSTATION_COMMON\n\tbool \"common\"\n",
    f"{EMULATORS}/duckstation/Config.in": (
        "config BR2_PACKAGE_DUCKSTATION\n\tbool \"duckstation\"\n"
        "\tselect BR2_PACKAGE_DUCKSTATION_COMMON\n"
    ),
    f"{EMULATORS}/duckstation-legacy/Config.in": (
        "config BR2_PACKAGE_DUCKSTATION_LEGACY\n\tbool \"legacy\"\n"
        "\tselect BR2_PACKAGE_DUCKSTATION_COMMON\n"
    ),
    # es_systems.yml keeps the catalogue alone (es_systems.yml:287-293).
    f"{ES_SYSTEM}/es_systems.yml": (
        "psx:\n  name: PlayStation\n  manufacturer: Sony\n  hardware: console\n"
        "mame:\n  name: MAME\n  hardware: arcade\n"
    ),
    f"{ES_SYSTEM}/batocera-es-system.mk": (
        "$(eval $(call register,_shared.emulator.yml))\n"
        "$(eval $(call register-if-none-of,$(BATOCERA_ARCH),s905 bcm2835,hud._shared.emulator.yml))\n"
        "$(eval $(emulator-info-package))\n$(eval $(generic-package))\n"
    ),
    f"{ES_SYSTEM}/_shared.emulator.yml": "features: [padtokeyboard]\n",
    f"{ES_SYSTEM}/hud._shared.emulator.yml": "features: [hud]\n",
    f"{EMULATORS}/retroarch/retroarch/retroarch.mk": (
        "RETROARCH_CONF_OPTS = --enable-networking\n"
        "$(eval $(call register,libretro.emulator.yml))\n$(eval $(emulator-info-package))\n"
    ),
    f"{EMULATORS}/retroarch/retroarch/libretro.emulator.yml": "features: [netplay]\n",
    f"{EMULATORS}/retroarch/libretro/libretro-mame/libretro-mame.mk": (
        "$(eval $(call register,mame.libretro.core.yml))\n"
        "$(eval $(call register-if-kconfig,BR2_PACKAGE_BATOCERA_TARGET_X86_64_ANY,"
        "sega-arcade.mame.libretro.core.yml))\n$(eval $(emulator-info-package))\n"
    ),
    f"{EMULATORS}/retroarch/libretro/libretro-mame/mame.libretro.core.yml":
        "file_extensions: [zip, 7z]\nsystems:\n  - mame\n",
    f"{EMULATORS}/retroarch/libretro/libretro-mame/sega-arcade.mame.libretro.core.yml":
        "systems:\n  - model1\n",
    f"{EMULATORS}/mame/mame.mk": (
        "$(eval $(call register,mame.emulator.yml))\n$(eval $(emulator-info-package))\n"
    ),
    f"{EMULATORS}/mame/mame.emulator.yml": "file_extensions: [zip]\nsystems:\n  - mame\n",
    f"{EMULATORS}/duckstation-common/duckstation-common.mk": (
        "$(eval $(call register,duckstation.emulator.yml))\n$(eval $(emulator-info-package))\n"
    ),
    f"{EMULATORS}/duckstation-common/duckstation.emulator.yml": "file_extensions: [cue, chd]\n",
    f"{EMULATORS}/duckstation/duckstation.mk": (
        "DUCKSTATION_EMULATOR_INFO = duckstation.duckstation.core.yml\n"
        "$(eval $(emulator-info-package))\n"
    ),
    f"{EMULATORS}/duckstation/duckstation.duckstation.core.yml": "systems:\n  - psx\n",
    f"{EMULATORS}/duckstation-legacy/duckstation-legacy.mk": (
        "DUCKSTATION_LEGACY_EMULATOR_INFO = duckstation-legacy.duckstation.core.yml\n"
        "$(eval $(emulator-info-package))\n"
    ),
    f"{EMULATORS}/duckstation-legacy/duckstation-legacy.duckstation.core.yml": "systems:\n  - psx\n",
}


class _Body(io.BytesIO):
    def __init__(self, body: str):
        super().__init__(body.encode())

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def serve(files: dict[str, str], seen: list[str] | None = None):
    names = [path.removeprefix("configs/") for path in files if path.startswith("configs/")]
    exact = {
        f"{API}tags?per_page=100": json.dumps([{"name": "batocera-43.1"}, {"name": TAG}]),
        f"{API}contents/configs?ref={TAG}": json.dumps([{"name": name} for name in names]),
        f"{API}contents/buildroot?ref={TAG}": '{"type": "submodule", "sha": "0123abc"}',
        f"{API}git/trees/{TAG}?recursive=1": json.dumps(
            {"tree": [{"path": path, "type": "blob"} for path in files], "truncated": False}),
    }

    def urlopen(request, *_a, **_k):
        url = request.full_url
        if seen is not None:
            seen.append(url)
        if url in exact:
            return _Body(exact[url])
        if url.startswith("https://raw.githubusercontent.com/batocera-linux/buildroot/0123abc/"):
            return _Body("config BR2_aarch64\n\tselect BR2_ARCH_IS_64\n")
        path = url.removeprefix(RAW)
        if path in files:
            return _Body(files[path])
        status = 404 if url.startswith(RAW) else 403
        raise urllib.error.HTTPError(url, status, "refused", {}, None)

    return urlopen


def platform_yaml(files: dict[str, str]) -> dict:
    """What the platform scraper writes for the tree `files` hold at the newest tag."""
    from scraper import batocera_scraper

    # Called from setUpClass too, which the class decorator does not cover.
    online = mock.patch.dict(os.environ, {"RETROBIOS_OFFLINE": ""})
    with online, mock.patch("urllib.request.urlopen", serve(files)):
        return batocera_scraper.Scraper().generate_platform_yaml()


def selection(files: dict[str, str], seen: list[str] | None = None):
    from scraper.targets import batocera_targets_scraper

    with mock.patch("urllib.request.urlopen", serve(files, seen)):
        return batocera_targets_scraper.Scraper().build_selection(TAG)


@tests.ONLINE
class BoardsBuildWhatTheirPackagesRegister(unittest.TestCase):
    def test_each_board_gets_the_names_its_packages_register(self):
        found = selection(FILES)
        self.assertEqual(found.targets["x86_64"]["cores"], ["duckstation", "mame"])
        # No board without the x86_64 symbol builds standalone MAME or the
        # modern DuckStation: the libretro core keeps the name mame.
        self.assertEqual(found.targets["bcm2711"]["cores"],
                         ["duckstation", "duckstation-legacy", "mame"])

    def test_the_selection_names_everything_a_package_registers(self):
        found = selection(FILES)
        self.assertEqual(found.listed, {"duckstation", "duckstation-legacy", "mame"})
        self.assertEqual(found.emulators, {"duckstation", "duckstation-legacy", "mame"})
        self.assertEqual(found.offered["psx"]["emulators"], {
            "duckstation": {"duckstation": {}, "duckstation-legacy": {}}})
        self.assertEqual(found.offered["mame"]["emulators"], {
            "libretro": {"mame": {}}, "mame": {"mame": {}}})
        # A system only a symbol-gated overlay names is offered all the same.
        self.assertEqual(found.offered["model1"]["emulators"], {"libretro": {"mame": {}}})

    def test_only_the_registering_packages_are_read(self):
        seen: list[str] = []
        files = {**FILES, f"{EMULATORS}/hatari/hatari.mk": "HATARI_VERSION = 2.6\n"}
        selection(files, seen)
        self.assertNotIn(f"{RAW}{EMULATORS}/hatari/hatari.mk", seen)
        self.assertIn(f"{RAW}{EMULATORS}/mame/mame.mk", seen)

    def test_a_tree_that_names_no_emulator_anywhere_stops_the_scrape(self):
        bare = {path: text for path, text in FILES.items()
                if not path.endswith((".emulator.yml", ".core.yml"))}
        with self.assertRaisesRegex(RuntimeError, "no emulator"):
            selection(bare)

    def test_an_info_file_no_package_registers_is_named(self):
        files = {**FILES, f"{EMULATORS}/mame/stray.emulator.yml": "systems:\n  - mame\n"}
        with mock.patch("sys.stderr") as stderr:
            found = selection(files)
        self.assertNotIn("stray", found.listed)
        written = "".join(call.args[0] for call in stderr.write.call_args_list)
        self.assertIn("stray.emulator.yml", written)


@tests.ONLINE
class TheFormerListStillDecides(unittest.TestCase):
    """A tree whose es_systems.yml names emulators is read from it, whatever
    info files its packages ship: Batocera 43 already registered them for
    their features."""

    def test_es_systems_wins_over_the_registered_files(self):
        files = {
            **FILES,
            f"{ES_SYSTEM}/es_systems.yml": (
                "psx:\n  emulators:\n    libretro:\n"
                "      swanstation: {requireAnyOf: [BR2_PACKAGE_RETROARCH]}\n"
            ),
        }
        found = selection(files)
        self.assertEqual(found.targets["x86_64"]["cores"], ["swanstation"])
        self.assertEqual(found.listed, {"swanstation"})
        self.assertEqual(found.offered["psx"]["emulators"]["libretro"], {
            "swanstation": {"requireAnyOf": ["BR2_PACKAGE_RETROARCH"]}})


SYSTEMS_LIST = "package/batocera/core/batocera-scripts/scripts/batocera-systems"
DEFAULTS = "python-src/batocera-launch/resources/defaults/config.yml"
CONFIGGEN_DEFAULTS = "package/batocera/core/batocera-configgen/configs/configgen-defaults.yml"

# batocera-systems as Batocera 44 writes it: the Mega-CD under megacd.
SYSTEMS_TEXT = '''#!/usr/bin/env python3
systems = {
    "megacd": { "name": "Sega Mega-CD", "biosFiles": [ { "md5": "2efd74e3232ff260e371b99f84024f7f", "file": "bios/bios_CD_U.bin" } ] },
    "namco2x6": { "name": "Namco2x6", "biosFiles": [ { "md5": "", "file": "bios/namco2x6/r27v1602f.7d" } ] },
    "namco22": { "name": "Namco System 22", "biosFiles": [ { "md5": "", "file": "bios/namcoc74.zip" } ] },
}

def checkBios(systems, prefix):
    pass
'''

DEFAULTS_TEXT = (
    "default:\n  emulator: libretro\n  core: mame\n"
    "psx:\n  emulator: duckstation\n  core: duckstation\n"
    "voxatron:\n  emulator: lexaloffle\n  core: vox_official\n"
    "xbox:\n  emulator: xemu\n  core: xemu\n"
)


@tests.ONLINE
class ThePlatformScrapeFollowsTheTree(unittest.TestCase):
    """The scraper reads the launch code the tag holds: batocera-launch and
    the registered files at Batocera 44."""

    @classmethod
    def setUpClass(cls) -> None:
        from tests.batocera_launch_tree import launch_tree

        cls.files = {**FILES, **launch_tree(), SYSTEMS_LIST: SYSTEMS_TEXT, DEFAULTS: DEFAULTS_TEXT}
        cls.config = platform_yaml(cls.files)

    def test_the_version_and_source_are_those_of_the_tag(self):
        self.assertEqual(self.config["version"], "44")
        self.assertEqual(self.config["source"], f"{RAW}{SYSTEMS_LIST}")

    def test_the_cores_are_what_the_boards_build_of_the_registry(self):
        # xemu is a default no package of the tree builds: left out. Voxatron's
        # binary is one the user supplies, so its launcher counts.
        self.assertEqual(
            self.config["cores"], ["duckstation", "duckstation-legacy", "mame", "vox_official"]
        )
        self.assertEqual(
            self.config["standalone_cores"],
            ["duckstation", "duckstation-legacy", "lexaloffle", "mame", "vox_official"],
        )
        self.assertEqual(self.config["dual_mode_cores"], ["mame"])
        self.assertEqual(self.config["libretro_systems"], {"mame": ["mame", "model1"]})

    def test_the_launcher_records_are_those_of_emulators_the_boards_run(self):
        records = self.config["launchers"]
        self.assertEqual(
            sorted({record["emulator"] for record in records}),
            ["duckstation", "duckstation, duckstation-legacy", "lexaloffle", "mame"],
        )
        self.assertEqual(len(records), 14)
        self.assertTrue(all(r["source_ref"].startswith("python-src/") for r in records))

    def test_the_configs_folder_comes_from_the_common_paths(self):
        self.assertEqual(self.config["configs_root"]["path"], "/userdata/system/configs")
        self.assertTrue(self.config["configs_root"]["source_ref"].startswith(
            "python-src/python-batocera-common/batocera_common/paths.py:"))

    def test_the_new_keys_are_filed_under_our_systems(self):
        self.assertEqual(
            sorted(self.config["systems"]), ["namco-system22", "namco-system246", "sega-mega-cd"]
        )
        self.assertEqual(self.config["systems"]["namco-system22"]["native_id"], "namco22")
        self.assertEqual(self.config["systems"]["sega-mega-cd"]["native_id"], "megacd")

    def test_the_defaults_are_read_where_the_layout_keeps_them(self):
        # The configgen file of the former layout is not the one read.
        files = {**self.files, CONFIGGEN_DEFAULTS: "psx:\n  emulator: libretro\n  core: swanstation\n"}
        self.assertNotIn("swanstation", platform_yaml(files)["cores"])

    def test_a_tree_with_no_launch_code_stops_the_scrape(self):
        from scraper.launchers.configgen import LauncherShapeError

        bare = {path: text for path, text in self.files.items()
                if path != "python-src/batocera-launch/pyproject.toml"}
        with self.assertRaises(LauncherShapeError):
            platform_yaml(bare)

    def test_the_forks_keep_the_map_without_the_keys_of_batocera_44(self):
        from scraper import batocera_scraper

        self.assertNotIn("megacd", batocera_scraper.SYSTEM_SLUG_MAP)
        self.assertEqual(batocera_scraper.Scraper.slug_map["segacd"], "sega-mega-cd")

    def test_retrobat_files_its_mega_cd_beside_its_msu_md(self):
        """Apart, the two made two pages of one name."""
        from scraper import retrobat_scraper

        slugs = retrobat_scraper.SYSTEM_SLUG_MAP
        self.assertEqual(slugs["megacd"], slugs["megadrive-msu"])


if __name__ == "__main__":
    unittest.main()
