#!/usr/bin/env python3
"""What ships must satisfy the declaration that put it there.

A file reaches a pack because something asked for it: a platform's own list,
or a profile describing what a core loads. Whichever it was, the bytes shipped
have to satisfy that declaration. Two files in the collection did not, and
both were distributed for months before anyone compared them: a C128 kernal
that was two ROMs concatenated, and a Cave Story build the core would not
accept.

This is checked against the published manifests rather than the built packs,
because the manifest is what install.py fetches and it names the repository
path each entry comes from.
"""

from __future__ import annotations

import tests

import contextlib
import hashlib
import json
import os
import re
import unittest
import zipfile
from pathlib import Path

from core.hashing import md5_composite
from core.paths import sanitize_pack_path
from model.database import load_database
from model.platforms import load_platform_config
from model.profiles import load_emulator_profiles
from resolve.localfile import resolve_local_file
from resolve.nativemode import reads_file_contents

ROOT = Path(__file__).resolve().parent.parent


def _declared_digests(entry: dict) -> dict[str, set[str]]:
    """Every content value a declaration commits to, lowercased."""
    out: dict[str, set[str]] = {}
    for algo in ("md5", "sha1"):
        raw = entry.get(algo)
        values = raw if isinstance(raw, list) else [raw]
        cleaned = set()
        for value in values:
            if isinstance(value, str) and value.strip():
                # Recalbox publishes several acceptable hashes per entry.
                cleaned.update(v.strip().lower() for v in value.split(",") if v.strip())
        if cleaned:
            out[algo] = cleaned
    return out


class ShippedFilesSatisfyTheirDeclaration(unittest.TestCase):
    def setUp(self):
        self.install = ROOT / "install"
        if not self.install.is_dir() or not list(self.install.glob("*.json")):
            self.skipTest("no published manifests in install/")

    def test_every_manifest_entry_matches_its_platform_declaration(self):
        """A pinned hash and the shipped bytes must be the same file.

        Only on platforms whose frontend reads the bytes. Under an existence
        mode the code never opens the file, so an upstream hash contradicted
        by the local dump is reported and the file still ships: withholding
        it would deny the frontend something it would have loaded.

        Only entries the platform pins by hash are checkable here. An entry
        with no declared hash commits to nothing, and one whose bytes come
        from a release asset is not in the working tree to hash.
        """
        violations = []
        checked = 0
        for manifest_path in sorted(self.install.glob("*.json")):
            platform = manifest_path.stem
            try:
                config = load_platform_config(platform, str(ROOT / "platforms"))
            except (FileNotFoundError, KeyError):
                continue
            if not reads_file_contents(config.get("verification_mode")):
                continue
            # A destination may be declared by more than one system, bare in
            # one and hash-constrained in another. The builder lets whichever
            # resolves claim it, so any of them satisfying the bytes is enough.
            declared: dict[str, list[dict]] = {}
            for system in config.get("systems", {}).values():
                for entry in system.get("files", []):
                    dest = entry.get("destination") or entry.get("name", "")
                    if dest:
                        declared.setdefault(
                            sanitize_pack_path(dest), []
                        ).append(entry)

            manifest = json.loads(manifest_path.read_text())
            for shipped in manifest.get("files", []):
                entries = declared.get(
                    sanitize_pack_path(shipped.get("dest", "")), []
                )
                entries = [e for e in entries if not e.get("zipped_file")]
                candidates = [(e, _declared_digests(e)) for e in entries]
                candidates = [(e, w) for e, w in candidates if w]
                if not candidates:
                    continue
                repo_path = shipped.get("repo_path", "")
                if not repo_path:
                    continue
                blob_path = ROOT / repo_path
                if not blob_path.is_file():
                    continue
                blob = blob_path.read_bytes()
                checked += 1
                digests = {
                    algo: [hashlib.new(algo, blob).hexdigest()]
                    for algo in ("md5", "sha1")
                }
                # Recalbox pins some arcade archives by the MD5 of their
                # members rather than of the container, which is what
                # md5_composite computes and what the resolver matches on.
                # A variant carries its hash after the extension
                # (cdimono1.zip.e6714b3d), so the name is not the test.
                with contextlib.suppress(zipfile.BadZipFile, OSError):
                    digests["md5"].append(md5_composite(str(blob_path)))
                # A declared MD5 can be shorter than 32 characters: compare by prefix.
                satisfied = any(
                    all(
                        any(
                            got.startswith(a)
                            for got in digests[algo]
                            for a in accepted
                        )
                        for algo, accepted in wanted.items()
                    )
                    for _e, wanted in candidates
                )
                if not satisfied:
                    first = candidates[0][1]
                    algo = sorted(first)[0]
                    # A core's copy at the path means the builder found no
                    # file with the pinned bytes and filled the slot for the
                    # core (generate_pack's core phase): the pin is to acquire.
                    filled = (" (a core's copy: the pinned file is not held, acquire it)"
                              if shipped.get("cores") and not shipped.get("systems") else "")
                    violations.append(
                        f"{platform}: {shipped['dest']} ships {repo_path} "
                        f"with {algo} {digests[algo][0]}, declared "
                        f"{sorted(first[algo])[0]}{filled}"
                    )
        self.assertEqual(
            violations, [],
            f"{len(violations)} of {checked} pinned entries ship contradicted "
            "bytes:\n  " + "\n  ".join(violations[:12]),
        )
        self.assertGreater(checked, 200, "the check reached almost nothing")


class ProfileContradictionsAreKnown(unittest.TestCase):
    """A profile's hash and the file answering to it may legitimately differ.

    Emulators ship their own build of a shared data file: four hiscore.dat
    versions are held, and ti99sim converts its cartridges differently from
    the release Recalbox pinned. What must not happen is such a file reaching
    a pack, because there the platform's own declaration governs and is
    checked above. This test records how many profile declarations no held
    file satisfies, so the number cannot grow unnoticed.
    """

    def test_the_count_of_unsatisfied_profile_hashes_is_known(self):
        database = ROOT / "database.json"
        if not database.is_file():
            self.skipTest("database.json not built")
        db = load_database(str(database))
        profiles = load_emulator_profiles(str(ROOT / "emulators"))
        unsatisfied = []
        for name, profile in sorted(profiles.items()):
            if profile.get("type") in ("alias", "launcher"):
                continue
            for entry in profile.get("files", []):
                if not isinstance(entry, dict) or entry.get("unsourceable"):
                    continue
                # Installed with the emulator on every platform: no pack
                # ships it, so the collection's copy answers nobody.
                if entry.get("bundled") and not entry.get("not_bundled_on"):
                    continue
                if not _declared_digests(entry):
                    continue
                path, status = resolve_local_file(
                    entry, db, dest_hint=entry.get("path", "")
                )
                if path and status == "hash_mismatch":
                    unsatisfied.append(f"{name}/{entry.get('name','')}")
        # The exact set, not a ceiling: a ceiling of 20 over 4 known cases
        # let 16 new ones through, and a swap of one case for another passed.
        self.assertEqual(sorted(unsatisfied), KNOWN_UNSATISFIED)


KNOWN_UNSATISFIED: list[str] = [
    # Amiberry's ROM table identifies the A2000 keyboard MCU by crc32
    # c23d280e and sha1 b5c4b8c3 (rommgr.cpp:141-142). The held
    # D8039HLC.rom is another dump (crc32 fb92a773), so the ROM to acquire
    # is still missing for every amiberry build. WinUAE credits the dump to
    # Individual Computers, and no public archive, forge or WinUAE release
    # up to 6.0.3 holds it (searched 2026-11-12). FS-UAE 5 carries the same
    # table entry (rommgr.cpp:131-132).
    "amiberry-7.1.1/D8039HLC.rom",
    "amiberry-8.0.0/D8039HLC.rom",
    "amiberry-8.2.2/D8039HLC.rom",
    "amiberry-8.3.0/D8039HLC.rom",
    "amiberry/D8039HLC.rom",
    "fsuae/D8039HLC.rom",
    # Yamaha_CX5MU.xml and Yamaha_AX200.xml name dumps no search returned.
    # The held files of those names are other dumps: the CX5MII's SFG-05 and
    # a CLK European MSX BIOS. openMSX 19.1 has no CX5MU.
    "openmsx-19.1/sfg-05.rom",
    "openmsx-20.0/cx5m_basic-bios1.rom",
    "openmsx-20.0/sfg-05.rom",
    "openmsx-21.0/cx5m_basic-bios1.rom",
    "openmsx-21.0/sfg-05.rom",
    "openmsx/cx5m_basic-bios1.rom",
    "openmsx/sfg-05.rom",
]


class ArchiveNamesDesignateArchives(unittest.TestCase):
    """A name ending in .zip must not designate a loose file.

    The alias collector matched a platform entry's name against the SHA1 its
    md5 pointed at without looking at zipped_file, and a zipped_file md5 is
    the member's, not the container's. d2fdc.zip became an alias of a loose
    256-byte state-machine-16.rom, and three platforms were served that ROM
    where they had asked for the archive.
    """

    def test_no_archive_name_resolves_to_a_loose_file(self):
        database = ROOT / "database.json"
        if not database.is_file():
            self.skipTest("database.json not built")
        db = load_database(str(database))
        loose = []
        for name, ids in db["indexes"]["by_name"].items():
            if not name.lower().endswith(".zip"):
                continue
            for sha1 in ids:
                path = db["files"].get(sha1, {}).get("path", "")
                base = os.path.basename(path).lower()
                # <name>.zip, or the repo's variant form <name>.zip.<md5prefix>
                if not re.match(r".*\.zip(\.[0-9a-f]{6,})?$", base):
                    loose.append(f"{name} -> {path}")
        # The only accepted case is ngpc.zip, whose md5 RetroDECK itself
        # declares against the loose Neo Geo Pocket Color BIOS. Counting it
        # let d2fdc.zip take its place unnoticed.
        self.assertEqual(
            sorted(loose),
            [
                "ngpc.zip -> bios/SNK/Neo Geo Pocket/"
                "SNK Neo-Geo Pocket Color BIOS (1999)(SNK)(en-ja).bin"
            ],
        )


if __name__ == "__main__":
    unittest.main()
