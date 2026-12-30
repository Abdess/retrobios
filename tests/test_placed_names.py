"""A destination can designate another file than the one its bare name is held under.

Sony serves the PS Vita system firmware, the font package and the
preinstalled package under one name, PSP2UPDAT.PUP. The collection keeps the
font package under it and the system firmware as PSVUPDAT.PUP. In vita3k/
the name is the system firmware: RetroBat installs vs0 from it and its pack
carried the font package twice.
"""

from __future__ import annotations

import tests

import hashlib
import json
import os
import shutil
import tempfile
import unittest
import zlib
from pathlib import Path

from collection.indexes import PLACED_NAMES, build_indexes, place_names
from resolve.localfile import resolve_local_file

REPO_ROOT = Path(__file__).resolve().parents[1]

SYSTEM = b"S" * 64
FONT = b"F" * 64


def record(path: str, data: bytes) -> dict:
    return {
        "path": path,
        "name": path.rsplit("/", 1)[-1],
        "size": len(data),
        "md5": hashlib.md5(data).hexdigest(),
        "crc32": f"{zlib.crc32(data):08x}",
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def sha1(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()


class PlacedNameIndex(unittest.TestCase):
    PLACED = {"vita3k/PSP2UPDAT.PUP": "PSVUPDAT.PUP"}

    def _indexes(self, files: dict) -> dict:
        indexes = build_indexes(files, {})
        place_names(indexes, files, self.PLACED)
        return indexes

    def test_the_destination_points_at_the_named_file(self):
        files = {
            sha1(SYSTEM): record("bios/Sony/Vita/PSVUPDAT.PUP", SYSTEM),
            sha1(FONT): record("bios/Sony/Vita/PSP2UPDAT.PUP", FONT),
        }
        indexes = self._indexes(files)
        self.assertEqual(indexes["by_path_suffix"]["vita3k/PSP2UPDAT.PUP"], [sha1(SYSTEM)])
        self.assertEqual(indexes["by_name"]["PSP2UPDAT.PUP"], [sha1(FONT)])

    def test_a_file_held_at_the_destination_keeps_it(self):
        files = {
            sha1(SYSTEM): record("bios/Sony/Vita/PSVUPDAT.PUP", SYSTEM),
            sha1(FONT): record("bios/Sony/Vita/vita3k/PSP2UPDAT.PUP", FONT),
        }
        indexes = self._indexes(files)
        self.assertEqual(indexes["by_path_suffix"]["vita3k/PSP2UPDAT.PUP"], [sha1(FONT)])

    def test_a_name_no_primary_holds_places_nothing(self):
        files = {sha1(FONT): record("bios/Sony/Vita/PSP2UPDAT.PUP", FONT)}
        self.assertNotIn("vita3k/PSP2UPDAT.PUP", self._indexes(files)["by_path_suffix"])

    def test_a_name_two_files_hold_places_nothing(self):
        files = {
            sha1(SYSTEM): record("bios/Sony/Vita/PSVUPDAT.PUP", SYSTEM),
            sha1(FONT): record("bios/Sony/TV/PSVUPDAT.PUP", FONT),
        }
        self.assertNotIn("vita3k/PSP2UPDAT.PUP", self._indexes(files)["by_path_suffix"])

    def test_another_revision_of_the_named_file_is_not_a_second_holder(self):
        files = {
            sha1(SYSTEM): record("bios/Sony/Vita/PSVUPDAT.PUP", SYSTEM),
            sha1(FONT): record("bios/Sony/Vita/.variants/PSVUPDAT.PUP.0123abcd", FONT),
        }
        indexes = self._indexes(files)
        self.assertEqual(indexes["by_path_suffix"]["vita3k/PSP2UPDAT.PUP"], [sha1(SYSTEM)])


class HashlessEntryTakesThePlacedFile(unittest.TestCase):
    def setUp(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        previous = os.getcwd()
        os.chdir(root)
        self.addCleanup(os.chdir, previous)
        Path("bios/Sony/Vita").mkdir(parents=True)
        Path("bios/Sony/Vita/PSVUPDAT.PUP").write_bytes(SYSTEM)
        Path("bios/Sony/Vita/PSP2UPDAT.PUP").write_bytes(FONT)
        files = {
            sha1(SYSTEM): record("bios/Sony/Vita/PSVUPDAT.PUP", SYSTEM),
            sha1(FONT): record("bios/Sony/Vita/PSP2UPDAT.PUP", FONT),
        }
        indexes = build_indexes(files, {})
        place_names(indexes, files, {"vita3k/PSP2UPDAT.PUP": "PSVUPDAT.PUP"})
        self.db = {"files": files, "indexes": indexes}

    def test_the_placed_destination_is_served_the_named_file(self):
        entry = {"name": "PSP2UPDAT.PUP", "destination": "vita3k/PSP2UPDAT.PUP"}
        self.assertEqual(
            resolve_local_file(entry, self.db, dest_hint="vita3k/PSP2UPDAT.PUP"),
            ("bios/Sony/Vita/PSVUPDAT.PUP", "path_exact"),
        )

    def test_the_name_elsewhere_keeps_its_file(self):
        entry = {"name": "PSP2UPDAT.PUP", "destination": "psvita/PSP2UPDAT.PUP"}
        self.assertEqual(
            resolve_local_file(entry, self.db, dest_hint="psvita/PSP2UPDAT.PUP"),
            ("bios/Sony/Vita/PSP2UPDAT.PUP", "name_exact"),
        )

    def test_a_declared_hash_outranks_the_place(self):
        entry = {
            "name": "PSP2UPDAT.PUP",
            "destination": "vita3k/PSP2UPDAT.PUP",
            "md5": hashlib.md5(FONT).hexdigest(),
        }
        self.assertEqual(
            resolve_local_file(entry, self.db, dest_hint="vita3k/PSP2UPDAT.PUP"),
            ("bios/Sony/Vita/PSP2UPDAT.PUP", "md5_exact"),
        )


class TheCollectionPlacesItsNames(unittest.TestCase):
    def test_every_placed_name_is_held_and_indexed(self):
        db = json.loads((REPO_ROOT / "database.json").read_text())
        for tail, held_name in PLACED_NAMES.items():
            holders = [
                digest for digest in db["indexes"]["by_name"].get(held_name, [])
                if db["files"][digest]["name"] == held_name
                and "/.variants/" not in db["files"][digest]["path"]
            ]
            self.assertEqual(len(holders), 1, held_name)
            self.assertEqual(db["indexes"]["by_path_suffix"].get(tail), holders, tail)


if __name__ == "__main__":
    unittest.main()
