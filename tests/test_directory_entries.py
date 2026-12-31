"""A profile entry that names a directory stands for the files under it.

Some cores read a whole tree: EasyRPG looks for an RTP under `rtp/2000/`,
O2EM for speech samples under `voice/`. The profile declares the directory,
the collection holds the files, and for a long time nothing joined the two:
the entry was resolved as one file called `rtp/2000/`, found nowhere, and
reported missing while 3 584 collected files stayed out of every pack.
"""

from __future__ import annotations

import tests

import hashlib
import json
import tempfile
import unittest
from unittest import mock
import zipfile
from pathlib import Path

import yaml

try:
    import jsonschema
except ImportError:
    jsonschema = None
from model.profiles import load_emulator_profiles, emulator_profiles_cache
from resolve.directories import directory_members, expand_directory_entries
from collection.indexes import build_indexes
from core.collectionfiles import should_skip
from packs import emulatorpack
from packs import manifest as packs_manifest
from packs import platformpack
from packs import emulatorcheck
from packs import gaps as packs_gaps
from packs import verdicts

HAS_JSONSCHEMA = jsonschema is not None
REPO_ROOT = Path(__file__).resolve().parent.parent

PROFILE = """\
emulator: Demo
type: libretro
display_name: Demo
systems: [demo-system]
cores: [demo]
files:
  - name: "RTP 2000"
    path: "rtp/2000/"
    type: directory
    category: game_data
    required: false
  - name: "Fonts"
    path: "demo/Fonts/"
    type: directory
    category: game_data
    required: false
"""

PLATFORM = {
    "platform": "Demo",
    "version": "2.1",
    "verification_mode": "existence",
    "base_destination": "",
    "cores": ["demo"],
    "systems": {
        "demo-system": {
            "files": [{"name": "boot.bin", "destination": "boot.bin"}],
        },
    },
}


class DirectoryFixture(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.bios = self.root / "bios"
        self.emulators = self.root / "emulators"
        self.platforms = self.root / "platforms"
        for directory in (self.bios, self.emulators, self.platforms):
            directory.mkdir()
        self.files: dict[str, dict] = {}
        self.sha1: dict[str, str] = {}

        self._add("SystemA/boot.bin", b"boot")
        self._add("Engine/demo/rtp/2000/Backdrop/a.png", b"backdrop")
        self._add("Engine/demo/rtp/2000/Music/b.mid", b"music")
        self._add("Engine/demo/rtp/2000/.variants/a.png.1234", b"older backdrop")

        (self.platforms / "demo.yml").write_text(yaml.dump(PLATFORM))
        (self.platforms / "_registry.yml").write_text(
            yaml.dump({"platforms": {"demo": {"config": "demo.yml"}}})
        )
        emulator_profiles_cache.clear()

    def tearDown(self):
        emulator_profiles_cache.clear()
        self._tmp.cleanup()

    def _add(self, relative: str, payload: bytes) -> None:
        path = self.bios / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
        sha1 = hashlib.sha1(payload).hexdigest()
        self.sha1[relative] = sha1
        self.files[sha1] = {
            "path": f"bios/{relative}",
            "name": path.name,
            "size": len(payload),
            "sha1": sha1,
            "md5": hashlib.md5(payload).hexdigest(),
            "sha256": hashlib.sha256(payload).hexdigest(),
            "crc32": f"{len(payload):08x}",
        }

    def _db(self) -> dict:
        """The index generate_db builds, over files stored where the test put them."""
        indexes = build_indexes(self.files, {})
        stored = {
            sha1: {**record, "path": str(self.root / record["path"])}
            for sha1, record in self.files.items()
        }
        return {"files": stored, "indexes": indexes}

    def _profiles(self, body: str = PROFILE) -> dict:
        (self.emulators / "demo.yml").write_text(body)
        emulator_profiles_cache.clear()
        return load_emulator_profiles(str(self.emulators))


class DirectoryMembers(DirectoryFixture):
    def test_every_file_under_the_tail_is_a_member(self):
        self.assertEqual(
            directory_members(self._db(), "rtp/2000/"),
            {
                "rtp/2000/Backdrop/a.png": self.sha1[
                    "Engine/demo/rtp/2000/Backdrop/a.png"
                ],
                "rtp/2000/Music/b.mid": self.sha1["Engine/demo/rtp/2000/Music/b.mid"],
            },
        )

    def test_a_directory_nobody_collected_has_no_member(self):
        self.assertEqual(directory_members(self._db(), "demo/Fonts/"), {})

    def test_a_tree_kept_under_a_former_folder_name_is_held(self):
        # ParaLLEl Xbox360 renamed Xenia-Edge/: the collection still files the
        # tree there, and each file lands under the name the core reads now.
        entry = {"name": "demo-new/2000/", "path": "demo-new/2000/", "type": "directory",
                 "aliases": ["rtp/2000/"]}
        members = expand_directory_entries([entry], self._db())
        self.assertEqual({m["path"] for m in members},
                         {"demo-new/2000/Backdrop/a.png", "demo-new/2000/Music/b.mid"})
        self.assertTrue(all("aliases" not in m for m in members))

    def test_two_trees_answering_one_tail_prove_nothing(self):
        """`voice/` under two unrelated parents is two directories, and merging
        them would hand one emulator the other's files."""
        self._add("Console/voice/E480.WAV", b"speech")
        self._add("Other/app/voice/hello.wav", b"another program")
        self.assertEqual(directory_members(self._db(), "voice/"), {})

    def test_one_tree_under_a_generic_name_is_enough(self):
        self._add("Console/voice/E480.WAV", b"speech")
        self.assertEqual(
            directory_members(self._db(), "voice/"),
            {"voice/E480.WAV": self.sha1["Console/voice/E480.WAV"]},
        )


class CrossReferenceReadsADirectory(DirectoryFixture):
    def _report(self, body: str = PROFILE) -> list[dict]:
        profiles = self._profiles(body)
        return packs_gaps.find_undeclared_files(
            PLATFORM, str(self.emulators), self._db(), profiles
        )

    def test_each_held_file_is_reported_as_held(self):
        held = {
            entry["path"]: entry["sha1"]
            for entry in self._report()
            if entry["in_repo"]
        }
        self.assertEqual(
            held,
            {
                "rtp/2000/Backdrop/a.png": self.sha1[
                    "Engine/demo/rtp/2000/Backdrop/a.png"
                ],
                "rtp/2000/Music/b.mid": self.sha1["Engine/demo/rtp/2000/Music/b.mid"],
            },
        )

    def test_a_directory_with_nothing_collected_stays_one_gap(self):
        gaps = [entry for entry in self._report() if not entry["in_repo"]]
        self.assertEqual([(g["name"], g["path"]) for g in gaps], [("Fonts", "demo/Fonts/")])

    def test_a_file_the_profile_also_names_is_reported_once(self):
        body = PROFILE + (
            '  - name: "b.mid"\n'
            '    path: "rtp/2000/Music/b.mid"\n'
            "    category: game_data\n"
            "    required: true\n"
        )
        paths = [entry["path"] for entry in self._report(body)]
        self.assertEqual(paths.count("rtp/2000/Music/b.mid"), 1)


class GapReportReadsADirectory(DirectoryFixture):
    """The gap report looked a directory up by bare name in an index that
    drops dot-names: cdogs' .wolf3d/, 695 files every pack carries, was
    listed as a file to source."""

    def test_a_held_hidden_directory_is_held(self):
        from packs.crossrefsource import entry_source

        self._add("Engine/cdogs/data/.wolf3d/N3D.cdogscpn/campaign.json", b"campaign")
        db = self._db()
        index = {
            "by_name": db["indexes"]["by_name"], "by_name_lower": {},
            "by_md5": {}, "by_crc32": {}, "by_sha256": {},
            "by_path_suffix": db["indexes"]["by_path_suffix"],
            "db_files": db["files"], "data_names": set(),
        }
        entry = {"name": ".wolf3d/", "path": "cdogs/data/.wolf3d/", "type": "directory"}
        self.assertEqual(entry_source(entry, index), "bios")
        self.assertIsNone(entry_source(
            {"name": "Fonts", "path": "demo/Fonts/", "type": "directory"}, index
        ))


class PackCarriesADirectory(DirectoryFixture):
    EXPECTED = {"rtp/2000/Backdrop/a.png", "rtp/2000/Music/b.mid"}

    def test_a_platform_pack_ships_the_tree(self):
        profiles = self._profiles()
        out = self.root / "dist"
        out.mkdir()
        zip_path = platformpack.generate_pack(
            "demo", str(self.platforms), self._db(), str(self.bios), str(out),
            emulators_dir=str(self.emulators),
            emu_profiles=profiles, offline=True,
        )
        with zipfile.ZipFile(zip_path) as archive:
            names = set(archive.namelist())
            self.assertEqual(
                archive.read("rtp/2000/Backdrop/a.png"), b"backdrop"
            )
        self.assertTrue(names >= self.EXPECTED, sorted(names))
        self.assertFalse([n for n in names if ".variants" in n])

    def test_the_install_manifest_lists_the_tree(self):
        profiles = self._profiles()
        manifest = packs_manifest.generate_manifest(
            "demo", str(self.platforms), self._db(), str(self.bios),
            str(self.platforms / "_registry.yml"),
            emulators_dir=str(self.emulators), emu_profiles=profiles,
            offline=True,
        )
        dests = {entry["dest"] for entry in manifest["files"]}
        self.assertTrue(dests >= self.EXPECTED, sorted(dests))
        json.dumps(manifest)

    def test_the_gap_report_is_computed_once_per_build(self):
        """The region grouping and phase 2 each ran find_undeclared_files with
        the same arguments: 30 reports for 15 manifests."""
        from packs import gaps as packs_gaps

        real = packs_gaps.find_undeclared_files
        calls: list[int] = []

        def counted(*a, **kw):
            calls.append(1)
            return real(*a, **kw)

        profiles = self._profiles()
        out = self.root / "counted"
        out.mkdir()
        with mock.patch.object(packs_gaps, "find_undeclared_files", counted):
            packs_manifest.generate_manifest(
                "demo", str(self.platforms), self._db(), str(self.bios),
                str(self.platforms / "_registry.yml"),
                emulators_dir=str(self.emulators), emu_profiles=profiles,
                offline=True,
            )
            self.assertEqual(len(calls), 1)
            platformpack.generate_pack(
                "demo", str(self.platforms), self._db(), str(self.bios), str(out),
                emulators_dir=str(self.emulators), emu_profiles=profiles,
                offline=True, regions=["north-america"],
            )
        self.assertEqual(len(calls), 2)

    def test_an_emulator_pack_ships_the_tree(self):
        self._profiles()
        out = self.root / "emu"
        out.mkdir()
        zip_path = emulatorpack.generate_emulator_pack(
            ["demo"], str(self.emulators), self._db(), str(self.bios), str(out),
            offline=True,
        )
        with zipfile.ZipFile(zip_path) as archive:
            names = set(archive.namelist())
        self.assertTrue(names >= self.EXPECTED, sorted(names))

    def test_verify_counts_what_the_emulator_pack_ships(self):
        self._profiles()
        result = emulatorcheck.verify_emulator(["demo"], str(self.emulators), self._db())
        held = {
            detail["name"]
            for detail in result["details"]
            if detail["status"] == verdicts.Status.OK
        }
        self.assertEqual(held, self.EXPECTED)
        missing = [
            detail["name"]
            for detail in result["details"]
            if detail["status"] == verdicts.Status.MISSING
        ]
        self.assertEqual(missing, ["Fonts"])


class UnansweredDirectoryDestination(unittest.TestCase):
    def test_a_directory_gap_is_named_by_its_path(self):
        from packs.extraplace import extra_dest

        tree = {"name": "registered/", "type": "directory",
                "path": "nand/system/Contents/registered/"}
        self.assertEqual(extra_dest(tree), "nand/system/Contents/registered/")
        folder = {"name": "snd_user.rpl", "path": "cafeLibs/"}
        self.assertEqual(extra_dest(folder), "cafeLibs/snd_user.rpl")


@unittest.skipUnless(HAS_JSONSCHEMA, "validating a schema needs jsonschema")
class ProfileContract(unittest.TestCase):
    """One way to say an entry is a directory, so one place reads it."""

    def _errors(self, entry: dict) -> list[str]:
        from jsonschema import Draft202012Validator

        schema = json.loads(
            (REPO_ROOT / "schemas" / "emulator.schema.json").read_text()
        )
        validator = Draft202012Validator(schema["properties"]["files"]["items"])
        return [error.message for error in validator.iter_errors(entry)]

    def test_a_name_that_is_a_directory_must_say_so(self):
        self.assertTrue(self._errors({"name": "voice/"}))
        self.assertEqual(self._errors({"name": "voice/", "type": "directory"}), [])

    def test_a_file_path_names_its_file(self):
        """`path: switch/` on prod.keys and title.keys sent every key to one
        destination: the emulator pack shipped a file named `switch` and
        verify counted five keys as one."""
        self.assertTrue(self._errors({"name": "prod.keys", "path": "switch/"}))
        self.assertTrue(
            self._errors({"name": "prod.keys", "standalone_path": "keys/"})
        )
        self.assertEqual(self._errors({"name": "prod.keys", "path": "switch/prod.keys"}), [])

    def test_the_marker_takes_no_other_value(self):
        self.assertTrue(self._errors({"name": "RTP", "path": "rtp/", "type": "folder"}))

    def test_a_directory_is_written_with_its_trailing_slash(self):
        self.assertTrue(
            self._errors({"name": "RTP", "path": "rtp/2000", "type": "directory"})
        )
        self.assertEqual(
            self._errors({"name": "RTP", "path": "rtp/2000/", "type": "directory"}),
            [],
        )

    def test_every_profile_follows_it(self):
        offenders = []
        for path in sorted((REPO_ROOT / "emulators").glob("*.yml")):
            document = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            offenders.extend(
                f"{path.name}: {entry.get('name')}"
                for entry in document.get("files") or []
                if self._errors_for_directory_rules(entry)
            )
        self.assertEqual(offenders, [])

    @staticmethod
    def _errors_for_directory_rules(entry: dict) -> bool:
        name = str(entry.get("name", ""))
        path = entry.get("path")
        if entry.get("type") == "directory":
            return isinstance(path, str) and not path.endswith("/")
        slashed = any(
            isinstance(entry.get(key), str) and entry[key].endswith("/")
            for key in ("path", "standalone_path")
        )
        return name.endswith("/") or "type" in entry or slashed


class CollectionScanAndIgnoreRules(unittest.TestCase):
    """Two rules that kept collected engine trees out of the repository."""

    def test_a_hidden_directory_of_an_engine_tree_is_scanned(self):
        """C-Dogs SDL reads its Wolfenstein campaigns from `data/.wolf3d/`.
        The scan dropped every dot-directory but `.variants`, so 695 files
        of a collected tree could not enter the database."""
        self.assertFalse(
            should_skip(Path("Game Engines/cdogs/data/.wolf3d/N3D.json"))
        )
        self.assertFalse(should_skip(Path("Sony/.variants/scph.bin.1234")))

    def test_hidden_files_and_tooling_directories_stay_out(self):
        for skipped in (
            "RPG Maker/mkxp-z/Fonts/.gitkeep",
            "Atari/.DS_Store",
            ".cache/large/file.bin",
            ".git/config",
        ):
            self.assertTrue(should_skip(Path(skipped)), skipped)

    def test_an_ignored_file_under_bios_is_a_registered_release_asset(self):
        """`.gitignore` is the register of release assets, path by path. A
        bare `data/` rule also matched every engine's own `data/` directory:
        1 525 collected files would have stayed uncommitted while the
        manifests pointed installers at them."""
        import subprocess

        listed = subprocess.run(
            ["git", "ls-files", "--others", "--ignored", "--exclude-standard", "bios"],
            cwd=REPO_ROOT, capture_output=True, text=True,
            check=False,
        )
        if listed.returncode != 0:
            self.skipTest("not a git checkout")
        registered = {
            line.strip()
            for line in (REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")
        }
        strays = [
            path for path in listed.stdout.splitlines() if path not in registered
        ]
        self.assertEqual(strays[:10], [], f"{len(strays)} ignored files not registered")


if __name__ == "__main__":
    unittest.main()
