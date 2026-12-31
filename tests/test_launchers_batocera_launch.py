#!/usr/bin/env python3
"""Batocera's launcher layer since Batocera 44, read from batocera-launch.

The tree is tests/batocera_launch_tree.py: blocks of batocera-44 (a3638a92)
at the lines they hold there, so each source_ref is checked against the
revision itself.
"""

from __future__ import annotations

import tests

import unittest
from collections import Counter

from model.launcherrecords import record_emulators
from scraper.launchers.batocera import Launcher
from scraper.launchers.batocera_configgen import PATHS_MODULE
from scraper.launchers.batocera_launch import (
    COMMON_PATHS,
    CORE_GROUP,
    EMULATOR_GROUP,
    PROJECT,
    LaunchTree,
    entry_points,
)
from scraper.launchers.batocera_launch_records import (
    core_file_options,
    environment_homes,
    extract_launchers,
    gsplus,
    handed_folders,
    melonds,
    mupen64plus,
    own_folder_files,
    written_folders,
    x16emu,
    xemu,
)
from scraper.launchers.batocera_launch_searches import duckstation, hatari, lexaloffle
from scraper.launchers.batocera_layout import CONFIGGEN_LAYOUT, LAUNCH_LAYOUT, layout_of
from scraper.launchers.configgen import LauncherPatternMissing, LauncherShapeError
from tests.batocera_launch_tree import EMULATORS, LAUNCH, LIBRETRO, PYTHON_SRC, launch_tree

DUCKSTATION = f"{EMULATORS}/duckstation.py"
HATARI = f"{EMULATORS}/hatari.py"
LEXALOFFLE = f"{EMULATORS}/lexaloffle.py"
SHADPS4 = f"{EMULATORS}/shadps4.py"
GSPLUS = f"{EMULATORS}/gsplus.py"
XROAR = f"{EMULATORS}/xroar.py"
AMIBERRY = f"{EMULATORS}/amiberry.py"
FLYCAST = f"{PYTHON_SRC}/batocera-launch-flycast/batocera_launch_flycast/emulator.py"
MAME = f"{PYTHON_SRC}/batocera-launch-mame/batocera_launch_mame/emulator.py"
MUPEN64PLUS = f"{PYTHON_SRC}/batocera-launch-mupen64plus/batocera_launch_mupen64plus/emulator.py"
XEMU_CHIHIRO = f"{PYTHON_SRC}/batocera-launch-xemu-chihiro/batocera_launch_xemu_chihiro/emulator.py"
XEMU_CHIHIRO_INFO = "package/batocera/emulators/xemu-chihiro/xemu-chihiro.emulator.yml"
O2EM = f"{LIBRETRO}/batocera_launch_libretro/cores/o2em.py"


def tree(changes: dict[str, str] | None = None) -> LaunchTree:
    return LaunchTree(launch_tree(changes).__getitem__)


def edited(path: str, old: str, new: str) -> dict[str, str]:
    """The file at `path` with `old` replaced, the edit refused when it changes nothing."""
    text = launch_tree()[path]
    if old not in text:
        raise AssertionError(f"{path} does not hold {old!r}")
    return {path: text.replace(old, new)}


def lines(launcher: Launcher) -> str:
    return launcher.source_ref.rsplit(":", 1)[1]


class EntryPoints(unittest.TestCase):
    TABLE = (
        "[project]\nname = 'x'\n\n"
        '[project.entry-points."batocera_launch.emulators"]\n'
        "# first the launchers of programs\n"
        "sh = 'batocera_launch.emulators.sh:Sh'\n\n"
        "dxx-rebirth = 'batocera_launch.emulators.dxx_rebirth:DXXRebirth'\n"
        '81 = "batocera_launch_libretro.cores.zx81:ZX81"\n'
        "\"quoted.name\" = 'pkg:Class'  # a comment\n\n"
        '[project.entry-points."batocera_launch.plugins"]\n'
        "flatpak = 'batocera_launch.plugins.flatpak:FlatpakPlugin'\n"
    )

    def test_each_name_gives_its_module_and_class(self):
        self.assertEqual(entry_points("pyproject.toml", self.TABLE, EMULATOR_GROUP), {
            "sh": ("batocera_launch.emulators.sh", "Sh"),
            "dxx-rebirth": ("batocera_launch.emulators.dxx_rebirth", "DXXRebirth"),
            "81": ("batocera_launch_libretro.cores.zx81", "ZX81"),
            "quoted.name": ("pkg", "Class"),
        })

    def test_the_table_ends_at_the_next_one(self):
        self.assertNotIn("flatpak", entry_points("pyproject.toml", self.TABLE, EMULATOR_GROUP))

    def test_a_project_without_the_table_raises(self):
        with self.assertRaises(LauncherPatternMissing):
            entry_points("pyproject.toml", self.TABLE, CORE_GROUP)

    def test_a_line_that_is_no_entry_point_raises(self):
        for line in ("sh = { path = 'x' }", "sh = 'module_without_class'", "sh"):
            text = self.TABLE.replace("sh = 'batocera_launch.emulators.sh:Sh'", line)
            with self.subTest(line=line), self.assertRaises(LauncherShapeError):
                entry_points("pyproject.toml", text, EMULATOR_GROUP)

    def test_an_empty_table_raises(self):
        text = '[project.entry-points."batocera_launch.emulators"]\n\n[build-system]\n'
        with self.assertRaises(LauncherShapeError):
            entry_points("pyproject.toml", text, EMULATOR_GROUP)


class TreePaths(unittest.TestCase):
    def test_the_constants_are_those_of_batocera_common(self):
        found = tree()
        self.assertEqual(found.bios, "/userdata/bios")
        self.assertEqual(found.paths["CONFIGS"], "/userdata/system/configs")
        self.assertEqual(found.paths_module, COMMON_PATHS)

    def test_a_paths_module_without_bios_raises(self):
        with self.assertRaises(LauncherShapeError):
            tree({COMMON_PATHS: "from pathlib import Path\nUSERDATA = Path('/userdata')\n"})

    def test_a_module_names_the_paths_it_imports_and_defines(self):
        paths = tree().module_paths(MAME)
        self.assertEqual(paths["USER_DECORATIONS"], "/userdata/decorations")
        self.assertEqual(paths["MAME_BIN_DIR"], "/usr/bin/mame")
        self.assertEqual(paths["_SOFT_DIR"], "/var/run/mame_software")
        self.assertEqual(paths["BIOS"], "/userdata/bios")

    def test_a_name_imported_from_elsewhere_is_no_path(self):
        self.assertNotIn("Command", tree().module_paths(MAME))

    def test_an_emulator_is_named_by_its_entry_points(self):
        found = tree()
        self.assertEqual(found.emulator(DUCKSTATION), "duckstation, duckstation-legacy")
        self.assertEqual(found.emulator(HATARI), "hatari")
        # The entry point names the package, which exports the class.
        self.assertEqual(found.emulator(FLYCAST), "flycast")
        self.assertEqual(found.emulator(MAME), "mame")
        self.assertEqual(found.emulator(O2EM, CORE_GROUP), "o2em")
        self.assertEqual(found.emulator_of(FLYCAST.removeprefix(f"{PYTHON_SRC}/")), "flycast")

    def test_a_module_no_entry_point_loads_raises(self):
        project = launch_tree()[PROJECT].replace(
            "hatari = 'batocera_launch.emulators.hatari:Hatari'\n", ""
        )
        with self.assertRaises(LauncherShapeError):
            tree({PROJECT: project}).emulator(HATARI)

    def test_a_class_keeps_the_folders_of_its_bases(self):
        members = tree().members(DUCKSTATION)
        self.assertEqual(members["self.bios_dir"], "/userdata/bios/<system>")
        self.assertEqual(members["self.roms_dir"], "/userdata/roms/<system>")

    def test_a_class_overrides_the_folder_it_redefines(self):
        found = tree()
        self.assertEqual(found.members(AMIBERRY)["self.bios_dir"], "/userdata/bios/amiga")
        self.assertEqual(found.members(FLYCAST)["self.bios_dir"], "/userdata/bios/dc")
        self.assertEqual(
            found.members(SHADPS4)["self.config_dir"], "/userdata/system/configs/shadPS4"
        )

    def test_the_first_base_wins_as_python_orders_them(self):
        # MAME(MAMEControllers, MAMEBezels, MAMEBase), and MAMEBase puts
        # MAMEPathsMixin before Emulator: the mixin's folders are MAME's.
        members = tree().members(MAME)
        self.assertEqual(members["self.bios_dir"], "/userdata/bios/mame")
        self.assertEqual(members["self.roms_dir"], "/userdata/roms/mame")
        self.assertEqual(members["self.saves_dir"], "/userdata/saves/mame")

    def test_an_override_that_names_no_path_hides_the_inherited_folder(self):
        changes = edited(FLYCAST, "        return BIOS / 'dc'", "        return self._chosen()")
        self.assertNotIn("self.bios_dir", tree(changes).members(FLYCAST))
        with self.assertRaises(LauncherShapeError):
            handed_folders(tree(changes))

    def test_the_game_folder_is_the_one_the_packs_know(self):
        constants = tree().module_constants(MAME)
        self.assertEqual(constants["self.rom.parent"], "<rom directory>")


class Duckstation(unittest.TestCase):
    def test_one_class_searches_for_both_cores(self):
        found = duckstation(tree())
        self.assertEqual([r.slot for r in found], ["NTSCU", "PAL", "NTSCJ", "Uni"])
        self.assertEqual(
            [r.emulator for r in found],
            ["duckstation, duckstation-legacy"] * 3 + ["duckstation"],
        )
        ntscu, uni = found[0], found[3]
        self.assertEqual(ntscu.kind, "names_searched")
        self.assertEqual(
            ntscu.names,
            ["scph101.bin", "scph1001.bin", "scph5501.bin", "scph7001.bin", "scph7501.bin"],
        )
        self.assertEqual(ntscu.search_dir, "/userdata/bios")
        self.assertEqual(ntscu.passes_to, "[BIOS] PathNTSCU")
        self.assertEqual(ntscu.fails_when_missing, "No PSX1 BIOS found")
        self.assertEqual(ntscu.fails_scope, "emulator")
        self.assertEqual(uni.names, ["psxonpsp660.bin", "ps1_rom.bin"])
        self.assertEqual(uni.passes_to, "[BIOS] PathNTSCU, PathPAL, PathNTSCJ")
        self.assertEqual(lines(ntscu), "53-77, 158-172, 278-295")

    def test_every_search_folds_case(self):
        # _find_bios lowercases the directory listing for both cores.
        self.assertTrue(all(r.case_insensitive for r in duckstation(tree())))

    def test_a_slot_no_core_is_refused_goes_to_both(self):
        drop = (
            "        if self._legacy:\n"
            "            # the legacy core knows nothing about a universal BIOS\n"
            "            found_bios.pop('Uni', None)\n"
        )
        found = duckstation(tree(edited(DUCKSTATION, drop, "")))
        self.assertEqual(found[3].emulator, "duckstation, duckstation-legacy")

    def test_a_drop_under_another_test_raises(self):
        changes = edited(DUCKSTATION, "        if self._legacy:\n", "        if self.old_core():\n")
        with self.assertRaises(LauncherShapeError):
            duckstation(tree(changes))

    def test_a_search_that_no_longer_folds_case_raises(self):
        changes = edited(DUCKSTATION, "file.name.lower(): file.name", "file.name: file.name")
        changes[DUCKSTATION] = changes[DUCKSTATION].replace("bios.lower()", "bios")
        with self.assertRaises(LauncherShapeError):
            duckstation(tree(changes))

    def test_a_region_without_a_config_key_raises(self):
        changes = edited(DUCKSTATION, "'NTSCJ': 'PathNTSCJ'}", "}")
        with self.assertRaises(LauncherShapeError):
            duckstation(tree(changes))


class Hatari(unittest.TestCase):
    def test_each_machine_tries_its_tos_versions_in_each_language(self):
        found = hatari(tree())
        self.assertEqual([r.slot for r in found], ["st", "ste", "megaste", "tt", "falcon"])
        st = found[0]
        self.assertEqual(st.emulator, "hatari")
        self.assertEqual(
            st.names, ["etos256{L}.img", "tos104{L}.img", "tos102{L}.img", "tos100{L}.img"]
        )
        self.assertEqual(
            st.expands, {"L": ["us", "uk", "de", "es", "fr", "it", "nl", "ru", "se", ""]}
        )
        self.assertEqual(st.search_dir, "/userdata/bios")
        self.assertEqual(st.passes_to, "--machine st --tos <file>")
        self.assertEqual(st.fails_when_missing, "No bios found for machine st")
        self.assertEqual(st.depends_on_option, "model, language")
        self.assertFalse(st.case_insensitive)
        self.assertEqual(lines(st), "36-70, 74-92, 112-113, 119-122")
        self.assertEqual(found[3].names, ["etos512{L}.img", "tos306{L}.img"])

    def test_two_different_messages_raise(self):
        changes = edited(
            HATARI, "raise BatoceraException(f'No bios found for machine {machine}')",
            "raise BatoceraException(f'No TOS for {machine}')",
        )
        text = changes[HATARI]
        first = text.index("No TOS for")
        changes[HATARI] = text[:first] + text[first:].replace("No TOS for", "Nothing for", 1)
        self.assertEqual(text.count("No TOS for"), 2)
        with self.assertRaises(LauncherShapeError):
            hatari(tree(changes))

    def test_a_tos_that_leaves_the_command_line_raises(self):
        changes = edited(
            HATARI, "            _find_best_tos(BIOS, machine, tos_version, tos_lang),\n",
            "            tos_path,\n",
        )
        with self.assertRaises(LauncherShapeError):
            hatari(tree(changes))


class FixedNames(unittest.TestCase):
    def test_xemu_writes_its_two_images(self):
        (record,) = xemu(tree())
        self.assertEqual(record.emulator, "xemu")
        self.assertEqual(record.kind, "fixed_name")
        self.assertEqual(record.names, ["Complex_4627.bin", "mcpx_1.0.bin"])
        self.assertEqual(record.passes_to, "[sys.files] flashrom_path, [sys.files] bootrom_path")
        self.assertIsNone(record.depends_on_option)
        self.assertEqual(lines(record), "93-95")

    def test_mupen64plus_writes_the_64dd_ipl_for_its_system(self):
        (record,) = mupen64plus(tree())
        self.assertEqual(record.emulator, "mupen64plus")
        self.assertEqual(record.names, ["64DD_IPL.bin"])
        self.assertEqual(record.passes_to, "[64DD] IPL-ROM")
        self.assertEqual(record.depends_on_option, "self.system == 'n64dd'")
        self.assertEqual(lines(record), "317-321")

    def test_melonds_names_the_files_of_each_console(self):
        ds, dsi = melonds(tree())
        self.assertEqual(ds.emulator, "melonds")
        self.assertEqual(ds.names, ["firmware.bin", "bios7.bin", "bios9.bin"])
        self.assertEqual(ds.passes_to, "DS.FirmwarePath, DS.BIOS7Path, DS.BIOS9Path")
        self.assertEqual(ds.depends_on_option, "melonds_console")
        self.assertEqual(lines(ds), "96-100, 118-121, 197-198")
        self.assertEqual(
            dsi.names, ["dsi_firmware.bin", "dsi_bios9.bin", "dsi_bios7.bin", "dsi_nand.bin"]
        )
        self.assertEqual(lines(dsi), "106-121, 197-198")

    def test_x16emu_passes_its_rom_on_the_command_line(self):
        (record,) = x16emu(tree())
        self.assertEqual(record.names, ["commanderx16/rom.bin"])
        self.assertEqual(record.passes_to, "command line -rom")
        self.assertEqual(lines(record), "52-53")

    def test_gsplus_names_the_rom_an_option_chooses(self):
        (record,) = gsplus(tree())
        self.assertEqual(record.names, ["ROM.03"])
        self.assertEqual(record.passes_to, "g_cfg_rom_path")
        self.assertEqual(record.depends_on_option, "gsplus_bios_filename")
        self.assertEqual(lines(record), "148")

    def test_a_rom_path_that_reads_no_option_raises(self):
        changes = edited(
            GSPLUS, "self.config.get_str('gsplus_bios_filename', 'ROM.03')", "'ROM.03'"
        )
        with self.assertRaises(LauncherShapeError):
            gsplus(tree(changes))

    def test_a_config_that_writes_no_bios_path_raises(self):
        changes = edited(MUPEN64PLUS, "str(BIOS / '64DD_IPL.bin')", "''")
        with self.assertRaises(LauncherShapeError):
            mupen64plus(tree(changes))


class OwnFolderFiles(unittest.TestCase):
    """Chihiro left xemu for a package of its own, whose class names its
    files under the BIOS folder of the system it runs."""

    def test_xemu_chihiro_names_the_files_of_its_system_folder(self):
        bios, firmware = own_folder_files(tree())
        self.assertEqual((bios.emulator, bios.build, bios.kind), ("xemu-chihiro", "standalone", "fixed_name"))
        self.assertEqual(bios.systems, ["chihiro"])
        self.assertEqual(bios.names, ["chihiro_xbox_bios.bin"])
        self.assertEqual(bios.search_dir, "/userdata/bios/chihiro")
        self.assertEqual(bios.passes_to, "[chihiro.roms] bios_path")
        self.assertIsNone(bios.depends_on_option)
        self.assertFalse(bios.fails_when_missing)
        self.assertEqual(lines(bios), "180-182")

    def test_a_file_handed_over_only_when_present_says_so(self):
        _bios, firmware = own_folder_files(tree())
        self.assertEqual(firmware.names, ["ver1305.bin"])
        self.assertEqual(firmware.search_dir, "/userdata/bios/chihiro")
        self.assertEqual(firmware.passes_to, "[chihiro.roms] net_firmware_path")
        self.assertEqual(firmware.depends_on_option, "net_firmware.is_file()")
        self.assertEqual(lines(firmware), "180-181, 185-186")

    def test_each_system_of_the_info_file_gets_its_folder(self):
        changes = {XEMU_CHIHIRO_INFO: "systems:\n  - chihiro\n  - name: triforce\n  - name: xbox\n    disabled: true\n"}
        found = own_folder_files(tree(changes))
        self.assertEqual(
            [(r.systems, r.search_dir) for r in found if r.names == ["ver1305.bin"]],
            [(["chihiro"], "/userdata/bios/chihiro"), (["triforce"], "/userdata/bios/triforce")],
        )

    def test_an_info_file_that_names_no_system_raises(self):
        with self.assertRaises(LauncherShapeError):
            own_folder_files(tree({XEMU_CHIHIRO_INFO: "features:\n  - netplay\n"}))

    def test_a_class_that_writes_no_file_of_its_folder_raises(self):
        changes = edited(XEMU_CHIHIRO, "self.bios_dir / 'chihiro_xbox_bios.bin'", "'chihiro_xbox_bios.bin'")
        changes[XEMU_CHIHIRO] = changes[XEMU_CHIHIRO].replace(
            "self.bios_dir / 'ver1305.bin'", "Path('ver1305.bin')")
        with self.assertRaises(LauncherShapeError):
            own_folder_files(tree(changes))

    def test_a_section_named_another_way_raises(self):
        changes = edited(XEMU_CHIHIRO, "roms = _section(config, 'chihiro.roms')", "roms = config.roms()")
        with self.assertRaises(LauncherShapeError):
            own_folder_files(tree(changes))

    def test_a_file_written_under_a_branch_raises(self):
        changes = edited(
            XEMU_CHIHIRO,
            "        roms['bios_path'] = str(self.bios_dir / 'chihiro_xbox_bios.bin')",
            "        if config: roms['bios_path'] = str(self.bios_dir / 'chihiro_xbox_bios.bin')",
        )
        with self.assertRaises(LauncherShapeError) as raised:
            own_folder_files(tree(changes))
        self.assertIn("under a branch", str(raised.exception))

    def test_a_module_without_the_section_helper_raises(self):
        changes = edited(XEMU_CHIHIRO, "def _section(", "def _table(")
        with self.assertRaises(LauncherShapeError):
            own_folder_files(tree(changes))


class Lexaloffle(unittest.TestCase):
    def test_each_system_runs_its_binary_from_the_bios_folder(self):
        pico, pico_lib, vox, vox_lib = lexaloffle(tree())
        self.assertEqual((pico.kind, pico.slot, pico.names), ("fixed_name", "pico8", ["pico-8/pico8"]))
        self.assertEqual(pico.passes_to, "exec")
        self.assertEqual(
            pico.fails_when_missing,
            "Lexaloffle official binary not found at /userdata/bios/pico-8/pico8, "
            "/userdata/bios/pico-8/pico8 is not set as executable",
        )
        self.assertEqual(lines(pico), "47-52, 80, 83-97")
        self.assertEqual((pico_lib.kind, pico_lib.search_dir), ("passes_path", "/userdata/bios/pico-8"))
        self.assertEqual(pico_lib.passes_to, "environment LD_LIBRARY_PATH")
        self.assertEqual(lines(pico_lib), "47-52, 80, 114-116, 122")
        self.assertEqual((vox.slot, vox.names), ("voxatron", ["voxatron/vox"]))
        self.assertEqual(vox_lib.search_dir, "/userdata/bios/voxatron")
        self.assertEqual(lines(vox), "53-58, 80, 83-97")

    def test_a_binary_no_longer_tested_raises(self):
        changes = edited(LEXALOFFLE, "if not paths.binary.exists():", "if not paths.root.exists():")
        with self.assertRaises(LauncherShapeError):
            lexaloffle(tree(changes))

    def test_a_system_looked_up_elsewhere_raises(self):
        changes = edited(LEXALOFFLE, "_SYSTEMS.get(self.system)", "_systems_of(self)")
        with self.assertRaises(LauncherShapeError):
            lexaloffle(tree(changes))


class HandedFolders(unittest.TestCase):
    def test_flycast_and_amiberry_hand_their_own_bios_folder(self):
        found = {r.emulator: r for r in handed_folders(tree()) if r.emulator != "mame"}
        flycast, amiberry = found["flycast"], found["amiberry"]
        self.assertEqual(flycast.kind, "passes_path")
        self.assertEqual(flycast.search_dir, "/userdata/bios/dc")
        self.assertEqual(flycast.passes_to, "environment FLYCAST_BIOS_PATH")
        self.assertEqual(lines(flycast), "254")
        self.assertEqual(amiberry.search_dir, "/userdata/bios/amiga")
        self.assertEqual(amiberry.passes_to, "rom_path")
        self.assertEqual(lines(amiberry), "360")

    def test_fsuae_takes_its_kickstarts_from_the_amiga_folder(self):
        (fsuae,) = [r for r in handed_folders(tree()) if r.emulator == "fsuae"]
        self.assertEqual(fsuae.kind, "passes_path")
        self.assertEqual(fsuae.search_dir, "/userdata/bios/amiga")
        self.assertEqual(fsuae.passes_to, "command line --kickstarts_dir")
        self.assertEqual(lines(fsuae), "172-182")

    def test_mame_passes_its_search_paths(self):
        found = [r for r in handed_folders(tree()) if r.emulator == "mame"]
        self.assertEqual(
            [(r.passes_to, r.search_dir, r.depends_on_option, lines(r)) for r in found],
            [
                ("command line -rompath", "<rom directory>;/userdata/bios/mame;/userdata/bios",
                 "mess_system is None", "84-85"),
                ("command line -rompath",
                 "<rom directory>;/userdata/bios/mame;/userdata/bios;/userdata/roms/mame;"
                 "/var/run/mame_software",
                 "not (mess_system is None) and soft_list in _SUBDIR_SOFT_LIST", "84, 87-88"),
                ("command line -rompath",
                 "<rom directory>;/userdata/bios/mame;/userdata/bios;/userdata/roms/mame",
                 "not (mess_system is None) and not (soft_list in _SUBDIR_SOFT_LIST)",
                 "84, 87, 90"),
                ("command line -samplepath", "/userdata/bios/mame/samples", None, "103-104"),
                ("command line -artpath",
                 "/var/run/mame_artwork/;/usr/bin/mame/artwork;/userdata/bios/mame/artwork;"
                 "/userdata/decorations", None, "105-106"),
                ("command line -crosshairpath", "/userdata/bios/mame/artwork/crosshairs",
                 None, "155-156"),
            ],
        )

    def test_a_folder_that_is_no_longer_handed_raises(self):
        changes = edited(AMIBERRY, "amiberryconf['rom_path'] = self.bios_dir", "pass")
        with self.assertRaises(LauncherShapeError):
            handed_folders(tree(changes))

    def test_an_environment_given_by_position_is_read(self):
        # Flycast passes Command(args, {...}): the mapping is the environment.
        text = launch_tree()[FLYCAST]
        self.assertNotIn("env=", text)
        self.assertIn("'FLYCAST_BIOS_PATH': self.bios_dir", text)


class WrittenFolders(unittest.TestCase):
    def test_openmsx_and_xroar_write_the_folders_into_their_config(self):
        found = written_folders(tree())
        self.assertEqual(
            [(r.emulator, r.search_dir, r.passes_to, lines(r)) for r in found],
            [
                ("openmsx", "/userdata/bios/Machines",
                 "written: filepool add -path /userdata/bios/Machines -types system_rom -position 1",
                 "102"),
                ("openmsx", "/userdata/bios/openmsx",
                 "written: filepool add -path /userdata/bios/openmsx -types system_rom -position 2",
                 "103"),
                ("xroar", "/userdata/bios/xroar", "written: rompath /userdata/bios/xroar", "64"),
            ],
        )
        self.assertTrue(all(r.kind == "passes_path" and r.names == [] for r in found))

    def test_a_config_that_names_no_bios_folder_raises(self):
        changes = edited(XROAR, """f'rompath {BIOS / "xroar"}',""", "'rompath roms',")
        with self.assertRaises(LauncherShapeError):
            written_folders(tree(changes))

    def test_lines_that_are_never_written_are_not_read(self):
        changes = edited(XROAR, "conf_file.write_text(", "log.debug(")
        with self.assertRaises(LauncherShapeError):
            written_folders(tree(changes))


class EnvironmentHomes(unittest.TestCase):
    def test_shadps4_finds_its_folder_from_xdg_data_home(self):
        (record,) = environment_homes(tree())
        self.assertEqual(record.emulator, "shadps4")
        self.assertEqual(record.kind, "passes_path")
        self.assertEqual(record.search_dir, "/userdata/system/configs")
        self.assertEqual(record.passes_to, "environment XDG_DATA_HOME")
        self.assertEqual(lines(record), "236, 248")

    def test_two_commands_with_two_folders_raise(self):
        text = launch_tree()[SHADPS4]
        self.assertEqual(text.count("'XDG_DATA_HOME': CONFIGS"), 2)
        changed = text.replace("'XDG_DATA_HOME': CONFIGS", "'XDG_DATA_HOME': _SAVES", 1)
        with self.assertRaises(LauncherShapeError):
            environment_homes(tree({SHADPS4: changed}))

    def test_a_command_without_the_variable_raises(self):
        changed = launch_tree()[SHADPS4].replace("'XDG_DATA_HOME': CONFIGS", "'HOME': CONFIGS")
        with self.assertRaises(LauncherShapeError):
            environment_homes(tree({SHADPS4: changed}))


class CoreFileOptions(unittest.TestCase):
    def test_each_core_class_names_the_file_its_option_defaults_to(self):
        o2em, neocd = core_file_options(tree())
        self.assertEqual((o2em.emulator, o2em.build, o2em.kind), ("o2em", "libretro", "core_option"))
        self.assertEqual(o2em.names, ["g7400.bin", "o2rom.bin"])
        self.assertEqual(o2em.passes_to, "core option o2em_bios")
        self.assertEqual(
            o2em.depends_on_option, "o2em_bios (default by self.system == 'videopacplus')"
        )
        self.assertEqual(lines(o2em), "38-39")
        self.assertEqual(neocd.names, ["neocd_z.rom (CDZ)"])
        self.assertEqual(neocd.depends_on_option, "neocd_bios")
        self.assertEqual(lines(neocd), "38-39")

    def test_an_option_without_a_literal_default_raises(self):
        changes = edited(
            O2EM, "default='g7400.bin' if self.system == 'videopacplus' else 'o2rom.bin'",
            "default=self.default_bios()",
        )
        with self.assertRaises(LauncherShapeError):
            core_file_options(tree(changes))

    def test_a_core_no_entry_point_loads_raises(self):
        project = f"{LIBRETRO}/pyproject.toml"
        changes = edited(project, "o2em = 'batocera_launch_libretro.cores.o2em:O2em'\n", "")
        with self.assertRaises(LauncherShapeError):
            core_file_options(tree(changes))


# (emulator, kind) -> records of platforms/batocera.yml as scraped at
# batocera-43.1 from configgen.
BATOCERA_43 = {
    ("amiberry", "passes_path"): 1,
    ("duckstation", "names_searched"): 4,
    ("duckstation-legacy", "names_searched"): 3,
    ("flycast", "passes_path"): 1,
    ("gsplus", "fixed_name"): 1,
    ("hatari", "names_searched"): 5,
    ("lexaloffle", "fixed_name"): 2,
    ("lexaloffle", "passes_path"): 2,
    ("mame", "passes_path"): 6,
    ("melonds", "fixed_name"): 2,
    ("mupen64plus", "fixed_name"): 1,
    ("neocd", "core_option"): 1,
    ("o2em", "core_option"): 1,
    ("openmsx", "passes_path"): 2,
    ("shadps4", "passes_path"): 1,
    ("x16emu", "fixed_name"): 1,
    ("xemu", "fixed_name"): 1,
    ("xroar", "passes_path"): 1,
}


class WholeExtraction(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.found = extract_launchers(launch_tree().__getitem__)

    def test_every_record_cites_the_launch_code(self):
        for record in self.found.records:
            self.assertTrue(record["source_ref"].startswith(f"{PYTHON_SRC}/"), record)

    def test_the_binaries_run_from_the_bios_folder_are_reported(self):
        self.assertEqual(self.found.bios_programs, frozenset({"lexaloffle"}))

    def test_what_configgen_gave_is_still_read(self):
        """Each emulator and kind of the 43.1 records has as many records.

        One class now runs both DuckStation cores (duckstation.py:176,
        202-204): a record names both, less the slot the class drops for the
        legacy core (283-285). The Chihiro image xemu named until 43 is one
        of the two files xemu-chihiro names. No 43.1 record named the
        Kickstart folder FS-UAE is started with (fsuae.py:177).
        """
        now: Counter[tuple[str, str]] = Counter(
            (name, record["kind"])
            for record in self.found.records for name in record_emulators(record)
        )
        self.assertEqual(dict(now), {
            **BATOCERA_43, ("xemu-chihiro", "fixed_name"): 2, ("fsuae", "passes_path"): 1})

    def test_the_legacy_core_now_folds_case_and_shares_its_records(self):
        legacy = [
            r for r in self.found.records if "duckstation-legacy" in record_emulators(r)
        ]
        self.assertEqual([r["slot"] for r in legacy], ["NTSCU", "PAL", "NTSCJ"])
        self.assertTrue(all(r["case_insensitive"] for r in legacy))

    def test_a_reader_that_no_longer_knows_its_class_stops_the_extraction(self):
        changes = edited(SHADPS4, "'XDG_DATA_HOME': CONFIGS", "'HOME': CONFIGS")
        with self.assertRaises(LauncherShapeError):
            extract_launchers(launch_tree(changes).__getitem__)


class Layouts(unittest.TestCase):
    def test_the_tree_that_holds_batocera_launch_is_read_as_such(self):
        files = launch_tree()
        self.assertIs(layout_of(files.__contains__), LAUNCH_LAYOUT)
        self.assertEqual(LAUNCH_LAYOUT.defaults, f"{LAUNCH}/resources/defaults/config.yml")
        self.assertEqual(len(LAUNCH_LAYOUT.launchers(files.__getitem__).records), 36)

    def test_the_tree_that_holds_configgen_is_read_as_such(self):
        self.assertIs(layout_of({PATHS_MODULE}.__contains__), CONFIGGEN_LAYOUT)
        self.assertTrue(CONFIGGEN_LAYOUT.defaults.endswith("configs/configgen-defaults.yml"))

    def test_a_tree_with_neither_or_both_raises(self):
        for held in (set(), {PATHS_MODULE, PROJECT}):
            with self.subTest(held=sorted(held)), self.assertRaises(LauncherShapeError):
                layout_of(held.__contains__)

    def test_the_configs_folder_is_read_from_the_common_paths(self):
        root = LAUNCH_LAYOUT.configs_root(launch_tree().__getitem__)
        self.assertEqual(root["path"], "/userdata/system/configs")
        self.assertEqual(root["from_bios"], "../system/configs")
        self.assertEqual(root["source_ref"], f"{COMMON_PATHS}:31-34, 38")


if __name__ == "__main__":
    unittest.main()
