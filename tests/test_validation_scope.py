"""The validation index only hears from the emulators the platform runs.

Built over every profile, ZEsarUX (standalone, a 48K cpc6128.rom) and ePSXe
judged RetroArch packs and the gaps page listed five hash mismatches with no
object. verify and the builder pass resolve_platform_cores' selection, and this
test fails if either hands the index the whole profile set again.
"""

from __future__ import annotations

import tests
from tests.sources import script_source

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


class ValidationIndexScope(unittest.TestCase):
    def test_no_index_over_every_profile(self):
        pattern = re.compile(r"build_validation_index\(\s*(emu_)?profiles\s*\)")
        for name in (
            "verify.py", "generate_pack.py", "packs/integrity.py", "packs/packhashes.py",
            "packs/platformcheck.py", "packs/extras.py", "packs/extraplace.py", "packs/extrascan.py",
            "packs/extraregions.py", "packs/extraresolver.py",
        ):
            source = script_source(name)
            with self.subTest(module=name):
                self.assertIsNone(pattern.search(source))

    def test_platform_paths_select_by_platform_cores(self):
        verify = script_source("verify.py")
        builder = script_source("generate_pack.py")
        self.assertRegex(
            verify,
            r"plat_cores = resolve_platform_cores\(config, profiles\)\s+"
            r"platform_profiles = \{name: profiles\[name\] for name in plat_cores\}",
        )
        self.assertRegex(
            verify,
            r"validation_index = build_validation_index\(\s*"
            r"platform_profiles, platform_builds\(config, profiles\)",
        )
        self.assertRegex(
            builder,
            r"for name in resolve_platform_cores\(config, emu_profiles\)\s*\}\s*"
            r"validation_index = build_validation_index\(\s*"
            r"platform_profiles, platform_builds\(config, emu_profiles\)",
        )


class OnlyTheBuildThatRunsIsHeard(unittest.TestCase):
    """POM2's application checks a sha256 before it keeps a ROM and its
    libretro core checks the size alone. The index merged both entries, and
    verify --emulator pom2 announced existence+sha256+size for the core."""

    PROFILE = {
        "type": "standalone + libretro",
        "files": [
            {"name": "apple2e.rom", "mode": "standalone", "size": 32768,
             "sha256": "c" * 64, "validation": ["size", "sha256"]},
            {"name": "apple2e.rom", "mode": "libretro", "size": 32768,
             "validation": ["size"]},
        ],
    }

    def checks(self, builds):
        from resolve.validation import build_validation_index

        return build_validation_index({"pom2": self.PROFILE}, builds)["apple2e.rom"]["checks"]

    def test_the_core_keeps_its_own_checks(self):
        from resolve.entryscope import single_build

        self.assertEqual(self.checks(single_build(False)), ["size"])

    def test_the_application_keeps_its_own(self):
        from resolve.entryscope import single_build

        self.assertEqual(self.checks(single_build(True)), ["sha256", "size"])

    def test_a_platform_runs_the_core_unless_it_names_the_application(self):
        from resolve.launches import PlatformLaunches

        named = PlatformLaunches(standalone=frozenset({"pom2"}))
        self.assertEqual(PlatformLaunches().builds("pom2", self.PROFILE), (False,))
        self.assertEqual(named.builds("pom2", self.PROFILE), (True,))
        self.assertEqual(self.checks(PlatformLaunches().builds), ["size"])
        self.assertEqual(self.checks(named.builds), ["sha256", "size"])

    def test_a_platform_running_both_hears_both(self):
        from resolve.launches import PlatformLaunches

        both = PlatformLaunches(standalone=frozenset({"pom2"}), dual=frozenset({"pom2"}))
        self.assertEqual(both.builds("pom2", self.PROFILE), (True, False))
        self.assertEqual(self.checks(both.builds), ["sha256", "size"])

    def test_a_core_profile_never_runs_standalone(self):
        # Recalbox calls its standalone ScummVM scummvm, the key of the
        # libretro core's profile, which documents no standalone build.
        from resolve.launches import PlatformLaunches

        named = PlatformLaunches(standalone=frozenset({"scummvm"}))
        self.assertEqual(named.builds("scummvm", {"type": "libretro"}), (False,))

    def test_platform_builds_reads_the_platform_lists(self):
        from resolve.standalone import platform_builds

        profiles = {"pom2": self.PROFILE}
        self.assertEqual(platform_builds({}, profiles)("pom2", self.PROFILE), (False,))
        config = {"standalone_cores": ["pom2"], "dual_mode_cores": ["pom2"]}
        self.assertEqual(platform_builds(config, profiles)("pom2", self.PROFILE), (True, False))

    def test_every_caller_says_which_build_runs(self):
        call = re.compile(r"build_validation_index\(([^()]*(?:\([^()]*\)[^()]*)*)\)")
        for name in ("verify.py", "generate_pack.py"):
            for arguments in call.findall(script_source(name)):
                if arguments.lstrip().startswith("profiles: dict"):
                    continue
                with self.subTest(module=name, call=" ".join(arguments.split())):
                    self.assertRegex(arguments, r",\s*(platform_builds|single_build)\(")

    def test_verify_reports_the_checks_of_the_build_asked_for(self):
        import hashlib
        import tempfile

        import yaml

        from packs.emulatorcheck import verify_emulator

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "emulators").mkdir()
            (root / "bios").mkdir()
            rom = root / "bios" / "apple2e.rom"
            rom.write_bytes(b"\0" * 32768)
            sha1 = hashlib.sha1(rom.read_bytes()).hexdigest()
            profile = {
                **self.PROFILE, "emulator": "POM2", "systems": ["apple-ii"],
                "source": "https://example.org/pom2", "cores": ["pom2"],
            }
            (root / "emulators" / "pom2.yml").write_text(yaml.safe_dump(profile))
            db = {
                "files": {sha1: {"path": str(rom), "name": "apple2e.rom", "size": 32768,
                                 "sha1": sha1, "md5": hashlib.md5(rom.read_bytes()).hexdigest()}},
                "indexes": {"by_name": {"apple2e.rom": [sha1]}, "by_md5": {}, "by_crc32": {},
                            "by_path_suffix": {}},
            }
            core = verify_emulator(["pom2"], str(root / "emulators"), db)
            application = verify_emulator(["pom2"], str(root / "emulators"), db, standalone=True)
        self.assertNotIn("sha256", core["verification_mode"])
        self.assertIn("sha256", application["verification_mode"])


class HleIndexScope(unittest.TestCase):
    def test_hle_index_reads_the_platform_cores(self):
        verify = script_source("verify.py")
        start = verify.index("    hle_index = {")
        block = verify[start:verify.index("}", start)]
        self.assertIn("for profile in platform_profiles.values()", block)
        self.assertNotIn("profiles.values()", block.replace("platform_profiles.values()", ""))


class ContentFoundLabelsTakeTheirRegionSlot(unittest.TestCase):
    """rustation scans its folder by sha256, so its scph1001.bin entry is a
    label. ROCKNIX ships the v2.0 dump under that name, which rustation
    boots (labelled scph1001_v20.bin), and verify called it a mismatch."""

    def test_an_alternative_dump_passes_under_the_label(self):
        import hashlib
        import tempfile

        from resolve.validation import build_validation_index, check_file_validation

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scph1001.bin"
            path.write_bytes(b"v2.0")
            v20 = hashlib.sha256(b"v2.0").hexdigest()
            profile = {
                "found_by": "content",
                "systems": ["sony-playstation"],
                "files": [
                    {"name": "scph1001.bin", "region": ["north-america"],
                     "validation": ["sha256"], "sha256": "a" * 64},
                    {"name": "scph1001_v20.bin", "region": ["north-america"],
                     "validation": ["sha256"], "sha256": v20},
                    {"name": "scph5500.bin", "region": ["japan"],
                     "validation": ["sha256"], "sha256": "b" * 64},
                ],
            }
            index = build_validation_index({"rustation": profile})
            self.assertIsNone(check_file_validation(str(path), "scph1001.bin", index))
            # Another region is another slot.
            self.assertIsNotNone(check_file_validation(str(path), "scph5500.bin", index))
            # A core that opens the file by name rejects it.
            index = build_validation_index({"rustation": {**profile, "found_by": "name"}})
            self.assertIsNotNone(check_file_validation(str(path), "scph1001.bin", index))


class GearcolecoWarnsOnAnUnknownRevision(unittest.TestCase):
    """Gearcoleco rejects a firmware by size only and logs an unknown CRC32
    before loading it (platforms/libretro/libretro.cpp:811-816, 875-876,
    928-935 at be1a3716): another OS-7 revision of 8 KiB runs."""

    def test_another_revision_passes(self):
        import tempfile

        import yaml

        from resolve.validation import build_validation_index, check_file_validation

        profile = yaml.safe_load(
            (REPO_ROOT / "emulators" / "gearcoleco.yml").read_text(encoding="utf-8")
        )
        index = build_validation_index({"gearcoleco": profile})
        with tempfile.TemporaryDirectory() as tmp:
            for name, size in (("colecovision.rom", 8192), ("eos.rom", 8192),
                               ("writer.rom", 32768)):
                path = Path(tmp) / name
                path.write_bytes(b"\x01" * size)
                with self.subTest(name=name):
                    self.assertIsNone(check_file_validation(str(path), name, index))
                path.write_bytes(b"\x01" * (size - 1))
                with self.subTest(name=name, size="short"):
                    self.assertIsNotNone(check_file_validation(str(path), name, index))


if __name__ == "__main__":
    unittest.main()
