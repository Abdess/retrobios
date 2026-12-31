"""A hashless platform entry takes no file filed under another maker.

AmberELEC's nec-pc-88 declares DISK.ROM with an empty md5. QUASI88 reads that
name as n88sub.rom, the 2 KB PC-88 disk ROM (libretro.c:1085), but the name
step served the 16 KB MSX disk ROM, the only primary called DISK.ROM. The
quasi88 alias could not point the name at the PC-88 file, since by_name
refuses an alias a primary already carries. by_shadowed_alias keeps it, and
the resolver reads it only once the system's own maker folder is all that
remains.
"""

from __future__ import annotations

import tests

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

import yaml

from model import cliargs, platforms
from resolve import cores, grouping, localfile
from model.database import load_database
from model.platforms import _platform_config_cache
from model.profiles import emulator_profiles_cache, load_emulator_profiles
from model.registry import list_registered_platforms, load_data_dir_registry
from resolve.localfile import resolve_local_file
from resolve.ownership import BUCKET_FOLDERS, names_manufacturer
from collection.indexes import shadowed_alias_index
from packs import manifest as packs_manifest, md5pack, naming as packs_naming, packplan, platformpack
from resolve import ownership
from packs.coverage import verify_platform

REPO_ROOT = Path(__file__).resolve().parent.parent

MSX_DISK = b"M" * 16384
PC88_DISK = b"N" * 2048

QUASI88 = """\
emulator: QUASI88
type: libretro
systems: [nec-pc-88]
cores: [quasi88]
files:
  - name: n88sub.rom
    path: quasi88/n88sub.rom
    required: false
    aliases: [N88SUB.ROM, DISK.ROM]
"""

PLATFORM = {
    "platform": "Handheld",
    "version": "1",
    "verification_mode": "md5",
    "base_destination": "",
    "cores": ["quasi88"],
    "systems": {
        "nec-pc-88": {
            "files": [
                {"name": "DISK.ROM", "destination": "bios/quasi88/DISK.ROM",
                 "required": True},
            ],
        },
        "microsoft-msx": {
            "files": [
                {"name": "DISK.ROM", "destination": "bios/Machines/DISK.ROM",
                 "required": True},
            ],
        },
    },
}


class _Collection(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._cwd = os.getcwd()
        os.chdir(self._tmp.name)
        for relative, payload in (
            ("bios/Microsoft/MSX/DISK.ROM", MSX_DISK),
            ("bios/NEC/PC-88/n88sub.rom", PC88_DISK),
        ):
            Path(relative).parent.mkdir(parents=True, exist_ok=True)
            Path(relative).write_bytes(payload)
        Path("emulators").mkdir()
        Path("platforms").mkdir()
        Path("emulators/quasi88.yml").write_text(QUASI88)
        Path("platforms/handheld.yml").write_text(yaml.dump(PLATFORM))
        Path("platforms/_registry.yml").write_text(
            yaml.dump({"platforms": {"handheld": {"config": "handheld.yml"}}})
        )
        subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts/generate_db.py"), "--force",
             "--bios-dir", "bios", "--output", "database.json"],
            check=True, capture_output=True,
        )
        self.db = load_database("database.json")
        _platform_config_cache.clear()
        emulator_profiles_cache.clear()
        self.config = platforms.load_platform_config("handheld", "platforms")
        self.profiles = load_emulator_profiles("emulators")

    def tearDown(self):
        _platform_config_cache.clear()
        emulator_profiles_cache.clear()
        os.chdir(self._cwd)
        self._tmp.cleanup()

    def _entry(self, system: str) -> dict:
        return self.config["systems"][system]["files"][0]

    def _manifest(self) -> dict:
        return packs_manifest.generate_manifest(
            "handheld", "platforms", self.db, "bios", "platforms/_registry.yml",
            emulators_dir="emulators", emu_profiles=self.profiles, offline=True,
        )


class ShadowedAliasIndex(_Collection):
    def test_the_alias_a_primary_carries_is_kept_apart(self):
        sha1 = hashlib.sha1(PC88_DISK).hexdigest()
        indexes = self.db["indexes"]
        self.assertEqual(indexes["by_shadowed_alias"]["DISK.ROM"], [sha1])
        self.assertNotIn(sha1, indexes["by_name"]["DISK.ROM"])

    def test_an_entry_with_no_single_content_designates_nothing(self):
        shadowed = [("a.rom", set(), ["B.ROM"]), ("c.rom", {"1" * 40}, ["B.ROM"])]
        by_name = {"a.rom": ["2" * 40, "3" * 40], "B.ROM": ["4" * 40]}
        self.assertEqual(
            shadowed_alias_index(shadowed, by_name), {"B.ROM": ["1" * 40]}
        )


class AProfileEntryPrefersItsSystemsMaker(_Collection):
    """Neko Project II reads the PC-88 KANJI1.ROM, XM7 the FM-7 one."""

    def _resolve(self, **entry) -> str | None:
        return resolve_local_file({"name": "DISK.ROM", "source_profile": "x", **entry}, self.db)[0]

    def test_the_makers_copy_answers(self):
        self.assertEqual(self._resolve(system="nec-pc-88"), "bios/NEC/PC-88/n88sub.rom")
        self.assertEqual(self._resolve(system="microsoft-msx"), "bios/Microsoft/MSX/DISK.ROM")

    def test_a_pack_extra_keeps_it_as_source_system(self):
        self.assertEqual(self._resolve(source_system="nec-pc-88"), "bios/NEC/PC-88/n88sub.rom")

    def test_a_maker_holding_none_leaves_the_name(self):
        Path("bios/NEC/PC-88/n88sub.rom").unlink()
        self.assertEqual(self._resolve(system="nec-pc-88"), "bios/Microsoft/MSX/DISK.ROM")

    def test_a_system_naming_no_maker_leaves_the_name(self):
        self.assertEqual(self._resolve(system="fm7"), "bios/Microsoft/MSX/DISK.ROM")


class HomonymsOfTheCollection(unittest.TestCase):
    """Entries whose name another machine's file also carries."""

    EXPECTED = {
        ("np2kai", "KANJI1.ROM"): "bios/NEC/PC-88/",
        ("np2kai", "KANJI2.ROM"): "bios/NEC/PC-88/",
        ("np2pi", "KANJI1.ROM"): "bios/NEC/PC-88/",
        ("np2pi", "KANJI2.ROM"): "bios/NEC/PC-88/",
        ("xm7", "KANJI1.ROM"): "bios/Fujitsu/FM-7/",
        ("xm7", "KANJI2.ROM"): "bios/Fujitsu/FM-7/",
        ("xm7", "KANJI.ROM"): "bios/Fujitsu/FM-7/",
        ("dolphin", "nand.bin"): "bios/Nintendo/Wii/",
        ("dolphin-mmjr2", "nand.bin"): "bios/Nintendo/Wii/",
        ("ishiiruka", "nand.bin"): "bios/Nintendo/Wii/",
        ("primehack", "nand.bin"): "bios/Nintendo/Wii/",
        ("triforce", "nand.bin"): "bios/Nintendo/Wii/",
    }

    def test_each_goes_to_its_own_machine(self):
        previous = os.getcwd()
        os.chdir(REPO_ROOT)
        self.addCleanup(os.chdir, previous)
        db = load_database("database.json")
        for (profile, name), folder in self.EXPECTED.items():
            entries = yaml.safe_load(Path(f"emulators/{profile}.yml").read_text(encoding="utf-8"))["files"]
            entry = next(e for e in entries if e["name"] == name)
            path, status = resolve_local_file(
                {**entry, "source_profile": profile}, db, dest_hint=entry.get("path") or ""
            )
            with self.subTest(profile=profile, name=name):
                if path is None and not os.path.exists("bios/Nintendo/Wii/nand.bin"):
                    self.skipTest("release asset not restored")
                self.assertTrue(str(path).startswith(folder), (path, status))


class DiskRomGoesToThePc88File(_Collection):
    def test_the_entry_knows_its_system(self):
        self.assertEqual(self._entry("nec-pc-88")["platform_system"], "nec-pc-88")

    def test_resolution(self):
        entry = self._entry("nec-pc-88")
        path, status = resolve_local_file(
            entry, self.db, dest_hint=entry["destination"]
        )
        self.assertEqual((path, status), ("bios/NEC/PC-88/n88sub.rom", "name_exact"))

    def test_the_msx_system_keeps_the_msx_file(self):
        entry = self._entry("microsoft-msx")
        path, _status = resolve_local_file(
            entry, self.db, dest_hint=entry["destination"]
        )
        self.assertEqual(path, "bios/Microsoft/MSX/DISK.ROM")

    def test_a_declared_hash_still_decides(self):
        entry = {**self._entry("nec-pc-88"), "md5": hashlib.md5(MSX_DISK).hexdigest()}
        path, status = resolve_local_file(entry, self.db)
        self.assertEqual((path, status), ("bios/Microsoft/MSX/DISK.ROM", "md5_exact"))

    def test_an_emulator_entry_is_not_narrowed(self):
        entry = {**self._entry("nec-pc-88"), "source_profile": "msx-emu"}
        path, _status = resolve_local_file(entry, self.db)
        self.assertEqual(path, "bios/Microsoft/MSX/DISK.ROM")

    def test_no_pc88_copy_leaves_it_missing_not_mismatched(self):
        Path("bios/NEC/PC-88/n88sub.rom").unlink()
        entry = self._entry("nec-pc-88")
        self.assertEqual(
            resolve_local_file(entry, self.db, dest_hint=entry["destination"]),
            (None, "not_found"),
        )

    def test_verify(self):
        report = verify_platform(self.config, self.db, "emulators", self.profiles)
        paths = {d["name"]: set() for d in report["details"]}
        for d in report["details"]:
            paths[d["name"]].add(d.get("path"))
        self.assertEqual(
            paths["DISK.ROM"],
            {"bios/NEC/PC-88/n88sub.rom", "bios/Microsoft/MSX/DISK.ROM"},
        )

    def test_pack(self):
        zip_path = platformpack.generate_pack(
            "handheld", "platforms", self.db, "bios", "out",
            emulators_dir="emulators", emu_profiles=self.profiles, offline=True,
        )
        with zipfile.ZipFile(zip_path) as zf:
            self.assertEqual(zf.read("bios/quasi88/DISK.ROM"), PC88_DISK)
            self.assertEqual(zf.read("bios/Machines/DISK.ROM"), MSX_DISK)

    def test_the_manifest_changes_only_that_row(self):
        manifest = self._manifest()
        original = (platforms.load_platform_config, localfile.system_makers)
        # Every module that reads the loader by its own name sees the stub.
        readers = (packs_manifest, md5pack, packs_naming, packplan, platformpack, platforms, cliargs, cores, grouping)

        def untagged(*args, **kwargs):
            config = original[0](*args, **kwargs)
            for system in config["systems"].values():
                for f in system.get("files") or []:
                    f.pop("platform_system", None)
            return config

        _platform_config_cache.clear()
        for module in readers:
            module.load_platform_config = untagged
        localfile.system_makers = lambda *args: frozenset()
        try:
            before = self._manifest()
        finally:
            for module in readers:
                module.load_platform_config = original[0]
            localfile.system_makers = original[1]
            _platform_config_cache.clear()
        rows = {f["dest"]: f for f in manifest["files"]}
        old_rows = {f["dest"]: f for f in before["files"]}
        self.assertEqual(rows["bios/quasi88/DISK.ROM"]["size"], len(PC88_DISK))
        self.assertEqual(old_rows["bios/quasi88/DISK.ROM"]["size"], len(MSX_DISK))
        del rows["bios/quasi88/DISK.ROM"], old_rows["bios/quasi88/DISK.ROM"]
        self.assertEqual(rows, old_rows)
        moved = len(MSX_DISK) - len(PC88_DISK)
        for key in ("total_size", "pack_size"):
            self.assertEqual(before[key] - manifest[key], moved)
        changed = {"files", "total_size", "pack_size", "generated"}
        self.assertEqual(
            json.dumps({k: v for k, v in manifest.items() if k not in changed}, sort_keys=True),
            json.dumps({k: v for k, v in before.items() if k not in changed}, sort_keys=True),
        )


class SiteSharesTheMakerTest(unittest.TestCase):
    def test_one_copy(self):
        self.assertIs(ownership.names_manufacturer, names_manufacturer)
        self.assertIs(ownership.BUCKET_FOLDERS, BUCKET_FOLDERS)


class NoHashlessNameMatchCrossesMakers(unittest.TestCase):
    """Every registered platform: a name match never lands on another maker."""

    def test_registry(self):
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(REPO_ROOT)
        db_path = REPO_ROOT / "database.json"
        if not db_path.exists():
            self.skipTest("database.json not built")
        db = load_database(str(db_path))
        registry = load_data_dir_registry("platforms")
        folders = {
            parts[1]
            for entry in db["files"].values()
            if len(parts := entry["path"].split("/")) >= 3 and parts[0] == "bios"
        } - BUCKET_FOLDERS
        crossings = []
        for platform in list_registered_platforms("platforms"):
            config = platforms.load_platform_config(platform, "platforms")
            for sys_id, system in config.get("systems", {}).items():
                makers = {f for f in folders if names_manufacturer(sys_id, f)}
                if not makers:
                    continue
                for entry in system.get("files") or []:
                    if any(entry.get(k) for k in ("sha1", "md5", "sha256", "crc32")):
                        continue
                    path, status = resolve_local_file(
                        entry, db, dest_hint=entry.get("destination", ""),
                        data_dir_registry=registry,
                    )
                    parts = (path or "").split("/")
                    if (
                        status.startswith("name")
                        and len(parts) >= 3
                        and parts[0] == "bios"
                        and parts[1] not in BUCKET_FOLDERS
                        and parts[1] not in makers
                    ):
                        crossings.append(f"{platform} {sys_id} {entry.get('name')}: {path}")
        self.assertEqual(crossings, [])


if __name__ == "__main__":
    unittest.main()
