#!/usr/bin/env python3
"""Scraper for RomM BIOS requirements.

Platform contributed by @PixNyb (#37).

Source: https://github.com/rommapp/romm
Format: JSON fixture mapping "slug:filename" to {size, crc, md5, sha1}
Hash: SHA1 primary (all four hashes available per entry)

RomM stores known BIOS hashes in known_bios_files.json, read through its
fixture store. When scanning or uploading firmware, RomM verifies: file
size must match AND at least one hash (MD5, SHA1, CRC32) must match the
entry of that name (firmware.py:verify_file_hashes). An arcade or Neo Geo
platform is read under the arcade key (firmware.py:25, 81-83). A file whose
name has no entry verifies when its size and MD5 or SHA1 are those of any
known BIOS (firmware.py:96-102).

RomM hashes files as opaque blobs (no ZIP content inspection). Arcade
BIOS ZIPs are matched by their container hash, which varies by MAME
version and ZIP tool. This is a known limitation (rommapp/romm#2888).

Folder structure: {library}/bios/{platform_slug}/{filename} (flat).
Slugs are IGDB-style platform identifiers.
"""

from __future__ import annotations

from .base_scraper import (
    BaseScraper,
    BiosRequirement,
    fetch_github_latest_version,
    fetch_text,
    json_object,
    systems_from_requirements,
)
from .romm_cores import CORES_PATH, core_maps

PLATFORM_NAME = "romm"

GITHUB_REPO = "rommapp/romm"

SOURCE_URL = (
    "https://raw.githubusercontent.com/rommapp/romm/{tag}"
    "/backend/models/fixtures/known_bios_files.json"
)

# Both tables name cores RomM can launch, so the pack carries what either
# needs: azahar, bsnes and genesis_plus_gx_wide exist only in the nightly one.
CORES_URL = "https://raw.githubusercontent.com/rommapp/romm/{tag}/" + CORES_PATH


def parse_player_cores(source: str) -> list[str]:
    """Every core named by the player's core tables, sorted."""
    return sorted(
        {core for table in core_maps(source).values() for cores, _ in table.values() for core in cores}
    )

# IGDB slug -> retrobios system ID
SLUG_MAP: dict[str, str] = {
    "3do": "3do",
    "64dd": "nintendo-64dd",
    "acpc": "amstrad-cpc",
    "amiga": "commodore-amiga",
    "arcade": "arcade",
    "atari-st": "atari-st",
    "atari5200": "atari-5200",
    "atari7800": "atari-7800",
    "atari8bit": "atari-400-800",
    "colecovision": "coleco-colecovision",
    "dc": "sega-dreamcast",
    "doom": "doom",
    "enterprise": "enterprise-64-128",
    "fairchild-channel-f": "fairchild-channel-f",
    "fba": "arcade",
    "fbneo": "arcade",
    "fds": "nintendo-fds",
    "gamegear": "sega-game-gear",
    "gb": "nintendo-gb",
    "gba": "nintendo-gba",
    "gbc": "nintendo-gbc",
    "genesis": "sega-mega-drive",
    "intellivision": "mattel-intellivision",
    "j2me": "j2me",
    "lynx": "atari-lynx",
    "mac": "apple-macintosh-ii",
    "mame": "arcade",
    "msx": "microsoft-msx",
    "msx2": "microsoft-msx",
    "nds": "nintendo-ds",
    "neo-geo-cd": "snk-neogeo-cd",
    "neogeoaes": "snk-neogeo-aes",
    "neogeomvs": "snk-neogeo-mvs",
    "nes": "nintendo-nes",
    "ngc": "nintendo-gamecube",
    "odyssey-2-slash-videopac-g7000": "magnavox-odyssey2",
    "pc-9800-series": "nec-pc-98",
    "pc-fx": "nec-pc-fx",
    "pokemon-mini": "nintendo-pokemon-mini",
    "ps2": "sony-playstation-2",
    "psp": "sony-psp",
    "psx": "sony-playstation",
    "satellaview": "nintendo-satellaview",
    "saturn": "sega-saturn",
    "scummvm": "scummvm",
    "segacd": "sega-mega-cd",
    "sharp-x68000": "sharp-x68000",
    "sms": "sega-master-system",
    "snes": "nintendo-snes",
    "sufami-turbo": "nintendo-sufami-turbo",
    "super-gb": "nintendo-sgb",
    "tg16": "nec-pc-engine",
    "turbografx-cd": "nec-pc-engine-cd",
    "tvc": "videoton-tvc",
    "videopac-g7400": "philips-videopac",
    "wolfenstein": "wolfenstein-3d",
    "x1": "sharp-x1",
    "xbox": "microsoft-xbox",
    "zxs": "sinclair-zx-spectrum",
}


# Slugs whose player runs the same core as another slug and reads firmware
# from its own folder. RomM keys the fixture by tg16 only, but its player maps
# both tg16 and turbografx-cd to mednafen_pce (backend/utils/emulatorjs_cores.py:84-85)
# and lists firmware per platform folder (backend/handler/filesystem/
# firmware_handler.py get_firmware_fs_structure), so a CD library without the
# system cards under its own slug cannot boot a disc.
#
# Mirrors are per file, not per core: a slug sharing a core with another reads
# only the firmware that core needs for its own system. The Neo Geo slugs run
# fbneo, as arcade does (emulatorjs_cores.py:10-21), and fbneo boots every Neo Geo
# game from neogeo.zip, but the fixture gives it to arcade alone. None mirrors
# every file of the slug.
#
# The romset slugs fbneo, fba and mame run the arcade cores on sets of their
# own folder (emulatorjs_cores.py:17-19), and RomM verifies an arcade BIOS
# left in any arcade platform's folder against the arcade entries
# (backend/models/firmware.py:25, 81-83). Each takes the sets its cores open:
# FinalBurn Neo for fbneo and fba, MAME 2003 and 2003-Plus for mame.
_FBNEO_SETS = (
    "bubsys.zip", "cchip.zip", "decocass.zip", "isgsm.zip", "midssio.zip",
    "neogeo.zip", "nmk004.zip", "pgm.zip", "skns.zip", "ym2608.zip",
)
_MAME2003_SETS = ("decocass.zip", "neogeo.zip", "pgm.zip", "skns.zip")

FIRMWARE_MIRRORS: dict[str, dict[str, tuple[str, ...] | None]] = {
    "tg16": {"turbografx-cd": None},
    "arcade": {
        "neogeoaes": ("neogeo.zip",),
        "neogeomvs": ("neogeo.zip",),
        "fbneo": _FBNEO_SETS,
        "fba": _FBNEO_SETS,
        "mame": _MAME2003_SETS,
    },
}


class Scraper(BaseScraper):
    """Scraper for RomM known_bios_files.json."""

    def __init__(self) -> None:
        self.tag = fetch_github_latest_version(GITHUB_REPO)
        super().__init__(url=SOURCE_URL.format(tag=self.tag))

    def fetch_requirements(self) -> list[BiosRequirement]:
        """Parse known_bios_files.json and return BIOS requirements."""
        raw = self._fetch_raw()

        if not self.validate_format(raw):
            raise ValueError("known_bios_files.json format validation failed")

        data = self._fetch_json()
        requirements: list[BiosRequirement] = []
        unmapped: set[str] = set()

        for key, entry in data.items():
            if ":" not in key:
                continue

            igdb_slug, filename = key.split(":", 1)
            system = SLUG_MAP.get(igdb_slug)
            if not system:
                unmapped.add(igdb_slug)
                continue

            sha1 = (entry.get("sha1") or "").strip() or None
            md5 = (entry.get("md5") or "").strip() or None
            crc32 = (entry.get("crc") or "").strip() or None
            size = int(entry["size"]) if entry.get("size") else None

            mirrors = [
                slug
                for slug, names in FIRMWARE_MIRRORS.get(igdb_slug, {}).items()
                if names is None or filename in names
            ]
            requirements.extend(
                BiosRequirement(
                    name=filename,
                    system=SLUG_MAP[slug],
                    sha1=sha1,
                    md5=md5,
                    crc32=crc32,
                    size=size,
                    destination=f"{slug}/{filename}",
                    required=True,
                    native_id=slug,
                    mirror_of=None if slug == igdb_slug else igdb_slug,
                )
                for slug in (igdb_slug, *mirrors)
            )

        # Skipped, the slug's files left romm.yml with exit 0 and the
        # rescrape diff showed nothing for entries never written.
        if unmapped:
            raise ValueError(f"unmapped IGDB slug {', '.join(sorted(unmapped))}: add it to SLUG_MAP")
        return requirements

    def validate_format(self, raw_data: str) -> bool:
        """Validate that raw_data is a JSON dict with slug:filename keys."""
        data = json_object(raw_data)
        if data is None:
            return False

        for key in list(data.keys())[:5]:
            if ":" not in key:
                return False
            if not isinstance(data[key], dict):
                return False
            if "md5" not in data[key] and "sha1" not in data[key]:
                return False

        return len(data) > 0

    def generate_platform_yaml(self) -> dict:
        """Generate a platform YAML config dict from scraped data."""
        requirements = self.fetch_requirements()

        systems = systems_from_requirements(requirements)

        return {
            "inherits": "emulatorjs",
            "platform": "RomM",
            "version": self.tag,
            "homepage": "https://romm.app",
            "source": self.url,
            "base_destination": "bios",
            "hash_type": "sha1",
            "verification_mode": "md5",
            # Firmware.verify_file_hashes: size, then md5, sha1 or crc.
            "hash_rule": "size_and_any_hash",
            "cores": parse_player_cores(
                fetch_text(CORES_URL.format(tag=self.tag))
            ),
            "systems": systems,
        }


def main() -> None:
    from scripts.scraper.base_scraper import scraper_cli

    scraper_cli(Scraper, "Scrape RomM BIOS requirements")


if __name__ == "__main__":
    main()
