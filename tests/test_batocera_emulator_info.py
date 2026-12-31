"""Batocera 44 moved the emulators of es_systems.yml into per-package files.

Each package ships `<name>.emulator.yml` and `<core>.<emulator>.core.yml`,
its .mk registers them and batocera-es-system builds the system list from
the files of the packages a board selects. The fixtures are cut from
batocera-44 (a3638a92).
"""

from __future__ import annotations

import tests

import textwrap
import unittest

from scraper import emulator_info as info
from scraper.es_systems import (
    es_systems_emulators,
    es_systems_libretro,
    es_systems_libretro_systems,
)

EMULATORS = "package/batocera/emulators"
ES_SYSTEM = "package/batocera/emulationstation/batocera-es-system"

# package/batocera/emulators/dolphin-emu/dolphin-emu.mk:20-21, 150
DOLPHIN_MK = textwrap.dedent("""\
    DOLPHIN_EMU_DEPENDENCIES += bluez5_utils hidapi xz host-xz sdl3 cpp-ipc

    $(eval $(call register,dolphin.emulator.yml))
    $(eval $(call register-if-kconfig,BR2_PACKAGE_BATOCERA_VULKAN,gfxbackend.dolphin.emulator.yml))

    $(eval $(emulator-info-package))
    $(eval $(cmake-package))
    """)

# package/batocera/emulationstation/batocera-es-system/batocera-es-system.mk:18-22, 81
ES_SYSTEM_MK = textwrap.dedent("""\
    $(eval $(call register,_shared.emulator.yml _global.emulator.yml lexaloffle.emulator.yml sh.emulator.yml))
    $(eval $(call register-if-kconfig,BR2_PACKAGE_BATOCERA_TARGET_X86_64_ANY,tdp._shared.emulator.yml))
    $(eval $(call register-if-none-of,$(BATOCERA_ARCH),s905 bcm2835 bcm2836,hud._shared.emulator.yml))
    $(eval $(call register-if-kconfig,BR2_PACKAGE_STELLA,stella.emulator.yml))

    $(eval $(emulator-info-package))
    $(eval $(generic-package))
    """)

# package/batocera/emulators/hatari/hatari.mk:13, 31
HATARI_MK = "HATARI_EMULATOR_INFO = hatari.emulator.yml\n\n$(eval $(emulator-info-package))\n"


def registered(path: str, package: str, **test: object) -> info.Registered:
    return info.Registered(path, package, info.When(**test))


class FileNames(unittest.TestCase):
    """registry.py:549-585 reads what a file is from its name."""

    def test_an_emulator_a_core_and_their_overlays(self):
        cases = {
            "duckstation.emulator.yml": ("emulator", "duckstation", "duckstation", False),
            "gfxbackend.duckstation.emulator.yml": ("emulator", "duckstation", "duckstation", True),
            "mame.libretro.core.yml": ("core", "mame", "libretro", False),
            "sega-arcade.mame.libretro.core.yml": ("core", "mame", "libretro", True),
            "_shared.emulator.yml": ("emulator", "_shared", "_shared", False),
            "hud._shared.emulator.yml": ("emulator", "_shared", "_shared", True),
        }
        for name, expected in cases.items():
            with self.subTest(name=name):
                self.assertEqual(tuple(info.identity(f"{EMULATORS}/x/{name}")), expected)

    def test_another_name_is_refused(self):
        for name in ("es_systems.yml", "libretro.core.yml", "notes.emulator.yaml"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                info.identity(f"{EMULATORS}/x/{name}")

    def test_an_info_file_is_told_by_its_suffix(self):
        self.assertTrue(info.is_info_file(f"{EMULATORS}/hatari/hatari.emulator.yml"))
        self.assertTrue(info.is_info_file(f"{EMULATORS}/x/a.libretro.core.yml"))
        self.assertFalse(info.is_info_file(f"{ES_SYSTEM}/es_systems.yml"))


class Registrations(unittest.TestCase):
    """What a package .mk registers (package/batocera/pkg-emulator-info.mk)."""

    def test_the_variable_names_the_files_of_its_package(self):
        self.assertEqual(
            info.registrations(f"{EMULATORS}/hatari/hatari.mk", HATARI_MK),
            [registered(f"{EMULATORS}/hatari/hatari.emulator.yml", "BR2_PACKAGE_HATARI")],
        )

    def test_a_file_registered_under_a_kconfig_symbol(self):
        found = info.registrations(f"{EMULATORS}/dolphin-emu/dolphin-emu.mk", DOLPHIN_MK)
        self.assertEqual(found, [
            registered(f"{EMULATORS}/dolphin-emu/dolphin.emulator.yml", "BR2_PACKAGE_DOLPHIN_EMU"),
            registered(f"{EMULATORS}/dolphin-emu/gfxbackend.dolphin.emulator.yml",
                       "BR2_PACKAGE_DOLPHIN_EMU", symbol="BR2_PACKAGE_BATOCERA_VULKAN"),
        ])

    def test_several_files_and_a_test_on_a_make_variable(self):
        found = info.registrations(f"{ES_SYSTEM}/batocera-es-system.mk", ES_SYSTEM_MK)
        package = "BR2_PACKAGE_BATOCERA_ES_SYSTEM"
        self.assertEqual([r.path.rsplit("/", 1)[-1] for r in found], [
            "_shared.emulator.yml", "_global.emulator.yml", "lexaloffle.emulator.yml",
            "sh.emulator.yml", "tdp._shared.emulator.yml", "hud._shared.emulator.yml",
            "stella.emulator.yml",
        ])
        self.assertEqual({r.package for r in found}, {package})
        self.assertEqual(found[5], registered(
            f"{ES_SYSTEM}/hud._shared.emulator.yml", package, variable="BATOCERA_ARCH",
            values=frozenset({"s905", "bcm2835", "bcm2836"}), negated=True))
        self.assertEqual(found[6].when, info.When(symbol="BR2_PACKAGE_STELLA"))

    def test_a_continued_assignment_and_an_addition(self):
        text = ("X_Y_EMULATOR_INFO = a.emulator.yml \\\n\tb.a.core.yml\n"
                "X_Y_EMULATOR_INFO += c.a.core.yml\n$(eval $(emulator-info-package))\n")
        found = info.registrations("package/p/x-y/x-y.mk", text)
        self.assertEqual([r.path for r in found], [
            "package/p/x-y/a.emulator.yml", "package/p/x-y/b.a.core.yml",
            "package/p/x-y/c.a.core.yml"])
        self.assertEqual({r.package for r in found}, {"BR2_PACKAGE_X_Y"})

    def test_registrations_no_macro_collects_reach_no_list(self):
        """pkg-emulator-info.mk:6-21: emulator-info-package is what adds a
        package's files to EMULATOR_INFO_PATHS."""
        self.assertEqual(info.registrations(
            f"{EMULATORS}/hatari/hatari.mk", "HATARI_EMULATOR_INFO = hatari.emulator.yml\n"), [])

    def test_a_registration_under_a_make_conditional_is_refused(self):
        text = ("ifeq ($(BR2_x86_64),y)\nHATARI_EMULATOR_INFO = hatari.emulator.yml\nendif\n"
                "$(eval $(emulator-info-package))\n")
        with self.assertRaisesRegex(RuntimeError, "conditional"):
            info.registrations(f"{EMULATORS}/hatari/hatari.mk", text)

    def test_an_unknown_registration_macro_is_refused(self):
        text = ("$(eval $(call register-ifeq,$(FOO),bar,hatari.emulator.yml))\n"
                "$(eval $(emulator-info-package))\n")
        with self.assertRaisesRegex(RuntimeError, "register-ifeq"):
            info.registrations(f"{EMULATORS}/hatari/hatari.mk", text)

    def test_the_variable_of_another_package_is_refused(self):
        text = "OTHER_EMULATOR_INFO = hatari.emulator.yml\n$(eval $(emulator-info-package))\n"
        with self.assertRaisesRegex(RuntimeError, "OTHER_EMULATOR_INFO"):
            info.registrations(f"{EMULATORS}/hatari/hatari.mk", text)


def registry(files: dict[str, tuple[str, str]], **conditions: dict) -> info.Registry:
    """A registry of `path: (package symbol, YAML)`, each file unconditional
    unless `conditions` gives its file name a test."""
    listed = [
        registered(path, package, **conditions.get(path.rsplit("/", 1)[-1], {}))
        for path, (package, _text) in files.items()
    ]
    return info.Registry(listed, {path: text for path, (_package, text) in files.items()})


# The emulator and core files of batocera-44, cut to what names a system.
TREE = {
    f"{ES_SYSTEM}/_shared.emulator.yml": ("BR2_PACKAGE_BATOCERA_ES_SYSTEM", "features: [x]\n"),
    f"{ES_SYSTEM}/hud._shared.emulator.yml": ("BR2_PACKAGE_BATOCERA_ES_SYSTEM", "features: [hud]\n"),
    f"{EMULATORS}/hatari/hatari.emulator.yml": ("BR2_PACKAGE_HATARI", textwrap.dedent("""\
        file_extensions: [st, msa, stx]
        systems:
          - atarist
        """)),
    # dosbox-x.emulator.yml:35-38
    f"{EMULATORS}/dosbox-x/dosbox-x.emulator.yml": ("BR2_PACKAGE_DOSBOX_X", textwrap.dedent("""\
        file_extensions: [pc, dos]
        systems:
          - name: dos
            as_emulator: dosboxx
            as_core: dosbox-x
        """)),
    # fsuae.emulator.yml:25-51
    f"{EMULATORS}/fsuae/fsuae.emulator.yml": ("BR2_PACKAGE_FSUAE", textwrap.dedent("""\
        file_extensions: [adf, zip]
        systems:
          - name: amiga1200
            as_core:
              - A1200
              - A4000
          - name: amigacd32
            as_core: CD32
            file_extensions: &amigacd32
              - bin
              - cue
          - name: amigacdtv
            as_core: CDTV
            file_extensions:
              values: *amigacd32
              add:
                - m3u
        """)),
    f"{EMULATORS}/retroarch/retroarch/libretro.emulator.yml": (
        "BR2_PACKAGE_RETROARCH", "features: [netplay]\n"),
    # libretro-mame/mame.libretro.core.yml and its x86_64 overlay
    f"{EMULATORS}/retroarch/libretro/libretro-mame/mame.libretro.core.yml": (
        "BR2_PACKAGE_LIBRETRO_MAME", textwrap.dedent("""\
        file_extensions: [zip, 7z, bin]
        systems:
          - name: mame
          - name: cdi
            disabled: true
        """)),
    f"{EMULATORS}/retroarch/libretro/libretro-mame/sega-arcade.mame.libretro.core.yml": (
        "BR2_PACKAGE_LIBRETRO_MAME", textwrap.dedent("""\
        systems:
          - name: model1
            file_extensions:
              remove:
                - 7z
          - name: model3
            file_extensions:
              - zip
        """)),
    f"{EMULATORS}/retroarch/libretro/libretro-dolphin/dolphin.libretro.core.yml": (
        "BR2_PACKAGE_LIBRETRO_DOLPHIN", "systems:\n  - gamecube\n"),
    # dolphin.emulator.yml: the emulator names its one core inline.
    f"{EMULATORS}/dolphin-emu/dolphin.emulator.yml": ("BR2_PACKAGE_DOLPHIN_EMU", textwrap.dedent("""\
        file_extensions: [gcm, iso]
        cores:
          dolphin:
            systems:
              - name: gamecube
              - name: wii
                file_extensions:
                  add: [wad]
        """)),
    # duckstation.emulator.yml lists nothing, each build is a core file.
    f"{EMULATORS}/duckstation-common/duckstation.emulator.yml": (
        "BR2_PACKAGE_DUCKSTATION_COMMON", "file_extensions: [cue, chd]\n"),
    f"{EMULATORS}/duckstation/duckstation.duckstation.core.yml": (
        "BR2_PACKAGE_DUCKSTATION", "systems:\n  - psx\n"),
    f"{EMULATORS}/duckstation-legacy/duckstation-legacy.duckstation.core.yml": (
        "BR2_PACKAGE_DUCKSTATION_LEGACY", "systems:\n  - psx\n"),
}
CONDITIONS = {
    "sega-arcade.mame.libretro.core.yml": {"symbol": "BR2_PACKAGE_BATOCERA_TARGET_X86_64_ANY"},
    "hud._shared.emulator.yml": {
        "variable": "BATOCERA_ARCH", "values": frozenset({"s905"}), "negated": True},
}
EVERY_PACKAGE = frozenset(package for package, _text in TREE.values())


def rows(offers: list[info.Offer]) -> set[tuple[str, str, str]]:
    return {(o.system, o.emulator, o.core) for o in offers}


class WhatTheRegistryOffers(unittest.TestCase):
    """registry.py:681-719 `_iter_system_emulator_cores`."""

    def setUp(self):
        self.registry = registry(TREE, **CONDITIONS)

    def test_every_registered_file(self):
        self.assertEqual(rows(self.registry.offers()), {
            ("atarist", "hatari", "hatari"),
            ("dos", "dosboxx", "dosbox-x"),
            ("amiga1200", "fsuae", "A1200"), ("amiga1200", "fsuae", "A4000"),
            ("amigacd32", "fsuae", "CD32"), ("amigacdtv", "fsuae", "CDTV"),
            ("mame", "libretro", "mame"), ("model1", "libretro", "mame"),
            ("model3", "libretro", "mame"),
            ("gamecube", "libretro", "dolphin"),
            ("gamecube", "dolphin", "dolphin"), ("wii", "dolphin", "dolphin"),
            ("psx", "duckstation", "duckstation"), ("psx", "duckstation", "duckstation-legacy"),
        })

    def test_a_disabled_system_is_not_offered(self):
        self.assertNotIn("cdi", {o.system for o in self.registry.offers()})

    def test_a_board_offers_what_its_packages_register(self):
        arm = EVERY_PACKAGE - {"BR2_PACKAGE_DUCKSTATION", "BR2_PACKAGE_FSUAE"}
        found = rows(self.registry.offers(arm))
        self.assertIn(("psx", "duckstation", "duckstation-legacy"), found)
        self.assertNotIn(("psx", "duckstation", "duckstation"), found)
        self.assertNotIn("fsuae", {emulator for _s, emulator, _c in found})
        # The x86_64 overlay is registered under a symbol this board lacks.
        self.assertNotIn(("model1", "libretro", "mame"), found)
        x86 = arm | {"BR2_PACKAGE_BATOCERA_TARGET_X86_64_ANY"}
        self.assertIn(("model1", "libretro", "mame"), rows(self.registry.offers(x86)))

    def test_the_extensions_follow_the_system_the_core_then_the_emulator(self):
        """registry.py:242-269, 326-333, 446-450."""
        by_row = {(o.system, o.emulator, o.core): o.extensions for o in self.registry.offers()}
        self.assertEqual(by_row["atarist", "hatari", "hatari"], ("st", "msa", "stx"))
        self.assertEqual(by_row["amiga1200", "fsuae", "A1200"], ("adf", "zip"))
        self.assertEqual(by_row["amigacd32", "fsuae", "CD32"], ("bin", "cue"))
        self.assertEqual(by_row["amigacdtv", "fsuae", "CDTV"], ("bin", "cue", "m3u"))
        self.assertEqual(by_row["mame", "libretro", "mame"], ("zip", "7z", "bin"))
        self.assertEqual(by_row["model1", "libretro", "mame"], ("zip", "bin"))
        self.assertEqual(by_row["model3", "libretro", "mame"], ("zip",))
        self.assertEqual(by_row["wii", "dolphin", "dolphin"], ("gcm", "iso", "wad"))
        self.assertEqual(by_row["psx", "duckstation", "duckstation"], ("cue", "chd"))

    def test_a_core_of_an_unregistered_emulator_is_refused(self):
        """registry.py:668-671."""
        without_retroarch = EVERY_PACKAGE - {"BR2_PACKAGE_RETROARCH"}
        with self.assertRaisesRegex(ValueError, "mame.libretro.*unregistered emulator"):
            self.registry.offers(without_retroarch)

    def test_a_test_on_a_make_variable_cannot_gate_an_emulator(self):
        gated = registry(TREE, **{"hatari.emulator.yml": {
            "variable": "BATOCERA_ARCH", "values": frozenset({"s905"}), "negated": True}})
        self.assertEqual(len(gated.offers()), 14)
        with self.assertRaisesRegex(RuntimeError, "BATOCERA_ARCH"):
            gated.offers(EVERY_PACKAGE)

    def test_a_scalar_pyyaml_reads_as_another_type_is_refused(self):
        """Batocera reads these files as YAML 1.2, where `on` is a string."""
        files = {f"{EMULATORS}/x/x.emulator.yml": ("BR2_PACKAGE_X", "systems:\n  - on\n")}
        with self.assertRaisesRegex(ValueError, "x.emulator.yml"):
            registry(files).offers()

    def test_a_system_written_twice_in_one_file_is_refused(self):
        """registry.py:368-385."""
        files = {f"{EMULATORS}/x/x.emulator.yml": (
            "BR2_PACKAGE_X", "systems:\n  - psx\n  - name: psx\n")}
        with self.assertRaisesRegex(ValueError, "psx"):
            registry(files).offers()

    def test_a_file_that_is_not_a_mapping_is_refused(self):
        files = {f"{EMULATORS}/x/x.emulator.yml": ("BR2_PACKAGE_X", "- a\n- b\n")}
        with self.assertRaisesRegex(ValueError, "x.emulator.yml"):
            registry(files)


class TheShapeEsSystemsHad(unittest.TestCase):
    """Every reader of es_systems.yml's `emulators:` reads the registry too."""

    def setUp(self):
        self.offered = info.offered_systems(registry(TREE, **CONDITIONS).offers())

    def test_each_system_lists_its_emulators_and_cores(self):
        self.assertEqual(self.offered["psx"]["emulators"], {
            "duckstation": {"duckstation": {}, "duckstation-legacy": {}}})
        self.assertEqual(self.offered["gamecube"]["emulators"], {
            "dolphin": {"dolphin": {}}, "libretro": {"dolphin": {}}})
        self.assertEqual(self.offered["dos"]["emulators"], {"dosboxx": {"dosbox-x": {}}})

    def test_a_system_accepts_what_any_of_its_cores_reads(self):
        """registry.py:730-741: the union, es_systems.py:53-54 sorts it."""
        self.assertEqual(self.offered["gamecube"]["extensions"], ["gcm", "iso"])
        self.assertEqual(self.offered["wii"]["extensions"], ["gcm", "iso", "wad"])

    def test_the_readers_of_es_systems_read_it(self):
        cores, standalone = es_systems_emulators(self.offered)
        self.assertIn("mame", cores)
        self.assertEqual(standalone, {
            "hatari", "dosboxx", "dosbox-x", "fsuae", "A1200", "A4000", "CD32", "CDTV",
            "dolphin", "duckstation", "duckstation-legacy"})
        self.assertEqual(es_systems_libretro(self.offered), {"mame", "dolphin"})
        self.assertEqual(es_systems_libretro_systems(self.offered, set()), {
            "dolphin": ["gamecube"], "mame": ["mame", "model1", "model3"]})


class TheSystemsOneFileNames(unittest.TestCase):
    """What a launcher reader asks of one emulator's file: the systems the
    emulator is started for."""

    def test_names_and_mappings_less_the_disabled(self):
        text = "systems:\n  - chihiro\n  - name: triforce\n  - name: xbox\n    disabled: true\n"
        self.assertEqual(info.named_systems(text, "x.emulator.yml"), ["chihiro", "triforce"])

    def test_a_file_without_systems_names_none(self):
        self.assertEqual(info.named_systems("features: [netplay]\n", "x.emulator.yml"), [])

    def test_a_file_that_is_no_mapping_raises(self):
        with self.assertRaises(ValueError):
            info.named_systems("- a\n- b\n", "x.emulator.yml")


class TheRegistryOfATree(unittest.TestCase):
    """pkg-emulator-info.mk:12-13: a package registers the files of its own folder."""

    FILES = {
        f"{EMULATORS}/hatari/hatari.mk": HATARI_MK,
        f"{EMULATORS}/hatari/hatari.emulator.yml": "systems:\n  - atarist\n",
        f"{EMULATORS}/hatari/stray.emulator.yml": "systems:\n  - falcon\n",
        f"{EMULATORS}/fsuae/fsuae.mk": "FSUAE_VERSION = 3.1\n",
        f"{EMULATORS}/fsuae/Config.in": "config BR2_PACKAGE_FSUAE\n",
        "package/batocera/core/batocera-system/batocera-system.mk": "$(eval $(generic-package))\n",
    }

    def read(self, files: dict[str, str], asked: list[list[str]]):
        def texts(paths: list[str]) -> dict[str, str]:
            asked.append(list(paths))
            return {path: files[path] for path in paths}

        return texts

    def test_the_registered_files_are_read_and_the_others_named(self):
        asked: list[list[str]] = []
        found, unregistered = info.tree_registry(self.FILES, self.read(self.FILES, asked))
        self.assertEqual(rows(found.offers()), {("atarist", "hatari", "hatari")})
        self.assertEqual(unregistered, [f"{EMULATORS}/hatari/stray.emulator.yml"])

    def test_only_the_makefiles_beside_an_info_file_are_read(self):
        asked: list[list[str]] = []
        info.tree_registry(self.FILES, self.read(self.FILES, asked))
        self.assertEqual(asked, [
            [f"{EMULATORS}/hatari/hatari.mk"], [f"{EMULATORS}/hatari/hatari.emulator.yml"]])

    def test_a_file_registered_and_absent_raises(self):
        files = {path: text for path, text in self.FILES.items()
                 if not path.endswith("/hatari.emulator.yml")}
        with self.assertRaisesRegex(RuntimeError, "hatari.emulator.yml"):
            info.tree_registry(files, self.read(files, []))

    def test_a_tree_without_info_file_gives_an_empty_registry(self):
        files = {"package/x/x.mk": "X_VERSION = 1\n"}
        found, unregistered = info.tree_registry(files, self.read(files, []))
        self.assertEqual((found.offers(), unregistered), ([], []))


if __name__ == "__main__":
    unittest.main()
