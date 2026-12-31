#!/usr/bin/env python3
"""Scraper for MiSTer FPGA BIOS requirements.

Source: ajgowans/BiosDB_MiSTer, branch db, file bios_db.json.zip
Format: MiSTer Downloader database (JSON inside a ZIP)
Hash: MD5

MiSTer verification logic (MiSTer-devel/Downloader_MiSTer):
- file_system.py:705-712, hash_file() is a plain MD5 of the file bytes
- jobs/process_db_index_worker.py:216, an installed file is up to date when
  its MD5 equals the description hash
- jobs/process_db_index_worker.py:242, integrity checks compare MD5 only,
  and the declared size is logged on failure but never gates the result
- jobs/fetch_file_worker.py:61-65, a freshly downloaded file is rejected on
  MD5 mismatch

The database carries no required/optional flag: every entry is installed
unless the user sets a tag filter, which defaults to empty (config.py:161).
Entries reached through the archives section (UniBIOS) are extracted from a
remote ZIP and carry the hash of the extracted member, not of the archive.
"""
from __future__ import annotations

import io
import json
import zipfile
from datetime import datetime, timezone

from .base_scraper import (
    BaseScraper,
    BiosRequirement,
    fetch_branch_head,
    fetch_bytes,
    json_object,
    systems_from_requirements,
)

PLATFORM_NAME = "misterfpga"

BIOSDB_REPO = "ajgowans/BiosDB_MiSTer"
SOURCE_URL = (
    "https://raw.githubusercontent.com/ajgowans/BiosDB_MiSTer/{rev}/bios_db.json.zip"
)

DB_MEMBER = "bios_db.json"

# Files live under games/ on the SD card, and base_destination carries that prefix
DB_ROOT = "games/"

# MiSTer core folder -> (retrobios system ID, display name, core repository)
# A core is one system: no two folders share an id. A folder whose machine a
# profile already names takes that id, the others spell the console section
# that files their ROMs.
SYSTEM_MAP = {
    "3DO": ("3do", "3DO Interactive Multiplayer", "3DO_MiSTer"),
    "Apple-IIgs": ("apple-iigs", "Apple IIGS", "Apple-IIgs_MiSTer"),
    "Astrocade": ("bally-astrocade", "Bally Astrocade", "Astrocade_MiSTer"),
    "AtariLynx": ("atari-lynx", "Atari Lynx", "AtariLynx_MiSTer"),
    "BasicMasterL3": (
        "hitachi-basic-master-level-3",
        "Hitachi Basic Master Level 3",
        "BasicMasterL3_MiSTer",
    ),
    "BeBox": ("be-bebox", "Be BeBox", ""),
    "CD-i": ("philips-cdi", "Philips CD-i", "CDi_MiSTer"),
    "COCO3": ("coco3", "Tandy Color Computer 3", "CoCo3_MiSTer"),
    "COSMAC-VIP": ("rca-cosmac-vip", "RCA COSMAC VIP", "COSMAC-VIP_MiSTer"),
    "Casio_PV-2000": ("casio-pv2000", "Casio PV-2000", "Casio_PV-2000_MiSTer"),
    "CoCo2": ("coco", "Tandy Color Computer 2", "CoCo2_MiSTer"),
    "CreatiVision": ("creativision", "VTech CreatiVision", "CreatiVision_MiSTer"),
    "DECAlphaStation200": (
        "dec-alphastation-200",
        "DEC AlphaStation 200",
        "DECAlphaStation200_MiSTer",
    ),
    "DX7": ("yamaha-dx7", "Yamaha DX7", ""),
    "EXL100": ("exelvision-exl100", "Exelvision EXL 100", "EXL100_MiSTer"),
    "FM-7": ("fm-7", "Fujitsu FM-7", "FM-7_MiSTer"),
    "GAMEBOY": ("nintendo-gb", "Game Boy / Game Boy Color", "Gameboy_MiSTer"),
    "GBA": ("nintendo-gba", "Game Boy Advance", "GBA_MiSTer"),
    "Gamate": ("gamate", "Bit Corporation Gamate", "Gamate_MiSTer"),
    "GameCom": ("tiger-game-com", "Tiger Game.com", "GameCom_MiSTer"),
    "GameKing": ("gameking", "TimeTop GameKing", "GameKing_MiSTer"),
    "Geneve": ("myarc-geneve-9640", "Myarc Geneve 9640", ""),
    "HP9K385": ("hp-9000-385", "HP 9000 Model 385", "HP9K385_MiSTer"),
    "HP9K425": ("hp-9000-425", "HP 9000 Model 425", ""),
    "HP9K715": ("hp-9000-715", "HP 9000 Model 715", "HP9K715_MiSTer"),
    "Hector": ("micronique-hector", "Micronique Hector", ""),
    "Hyperion": ("dynalogic-hyperion", "Dynalogic Hyperion", ""),
    "IBMRS6K7248": ("ibm-rs-6000-7248", "IBM RS/6000 7248", "IBMRS6K7248_MiSTer"),
    "IRIS4D": ("silicon-graphics-iris-4d", "Silicon Graphics IRIS 4D", "SGIIRIS4D_MiSTer"),
    "Intellivision": ("mattel-intellivision", "Mattel Intellivision", "Intv_MiSTer"),
    "Interact": ("interact", "Interact Home Computer", "Interact_MiSTer"),
    "Jaguar": ("atari-jaguar", "Atari Jaguar", "Jaguar_MiSTer"),
    "Laser500": ("vtech-laser-500", "VTech Laser 500", "Laser500_MiSTer"),
    "Loopy": ("loopy", "Casio Loopy", "Loopy_MiSTer"),
    "MACII": ("apple-macintosh-ii", "Apple Macintosh II", ""),
    "MACIICI": ("apple-macintosh-iici", "Apple Macintosh IIci", "MacIIci_MiSTer"),
    "MACIICX": ("apple-macintosh-iicx", "Apple Macintosh IIcx", ""),
    "MACIISI": ("apple-macintosh-iisi", "Apple Macintosh IIsi", ""),
    "MACPLUS": ("apple-macintosh", "Apple Macintosh Plus", "MacPlus_MiSTer"),
    "MACSE30": ("apple-macintosh-se-30", "Apple Macintosh SE/30", "MacSE30_MiSTer"),
    "MSX1": ("microsoft-msx", "MSX1", "MSX1_MiSTer"),
    "MTX512": ("memotech-mtx512", "Memotech MTX512", ""),
    "MacIIvx": ("apple-macintosh-iivx", "Apple Macintosh IIvx", ""),
    "MacLC": ("apple-macintosh-lc", "Apple Macintosh LC", "MacLC_MiSTer"),
    "MacLC475": ("apple-macintosh-lc-475", "Apple Macintosh LC 475", ""),
    "MacPPC7300": ("apple-power-macintosh", "Apple Power Macintosh 7300", "MacPPC7300_MiSTer"),
    "MacPortable": ("apple-macintosh-portable", "Apple Macintosh Portable", ""),
    "MacQuadra800": (
        "apple-macintosh-quadra-800",
        "Apple Macintosh Quadra 800",
        "MacQuadra800_MiSTer",
    ),
    "MacTwiggy": ("apple-macintosh-twiggy", "Apple Macintosh Twiggy prototype", ""),
    "Marty": ("fmtowns", "Fujitsu FM Towns Marty", "Marty_MiSTer"),
    "MegaCD": ("sega-mega-cd", "Sega CD / Mega-CD", "MegaCD_MiSTer"),
    "N64": ("nintendo-64", "Nintendo 64", "N64_MiSTer"),
    "NEOGEO": ("snk-neogeo", "Neo Geo AES / MVS", "NeoGeo_MiSTer"),
    "NES": ("nintendo-nes", "NES / Famicom Disk System", "NES_MiSTer"),
    "NGPC": ("ngpc", "Neo Geo Pocket Color", "NGPC_MiSTer"),
    "ngage": ("ngage", "Nokia N-Gage", "NGage_MiSTer"),
    "NUON": ("vm-labs-nuon", "VM Labs NUON", ""),
    "NeXT": ("next", "NeXT Computer", "NeXT_MiSTer"),
    "NeXT-Color": ("next-color", "NeXT Color", "NeXT-Color_MiSTer"),
    "NeoGeo-CD": ("snk-neogeo-cd", "Neo Geo CD", "NeoGeo_MiSTer"),
    "NeoGeoPocket": ("snk-neogeo-pocket", "Neo Geo Pocket", ""),
    "Osborne": ("osborne-1", "Osborne 1", "Osborne_MiSTer"),
    "P2000T": ("p2000t", "Philips P2000T", "P2000T_MiSTer"),
    "PC6001": ("pc60", "NEC PC-6001", "PC-6001_MiSTer"),
    "PC8001": ("pc80", "NEC PC-8001", "PC-8001_MiSTer"),
    "PC8801": ("nec-pc-88", "NEC PC-8801", "PC88_MiSTer"),
    "PCFX": ("pcfx", "NEC PC-FX", "PCFX_MiSTer"),
    "PSX": ("sony-playstation", "Sony PlayStation", "PSX_MiSTer"),
    "Pasopia7": ("toshiba-pasopia-7", "Toshiba Pasopia 7", "Pasopia7_MiSTer"),
    "Pentium-PC": ("ibm-pc", "Pentium PC", "Pentium-PC_MiSTer"),
    "Pippin": ("apple-pippin", "Apple Bandai Pippin", "BandaiPippin_MiSTer"),
    "PocketChallengeV2": (
        "pocket-challenge-v2",
        "Benesse Pocket Challenge V2",
        "WonderSwan_MiSTer",
    ),
    "PokemonMini": ("nintendo-pokemon-mini", "Pokemon Mini", "PokemonMini_MiSTer"),
    "SC3000": ("sc3000", "Sega SC-3000", "SC3000_MiSTer"),
    "SCV": ("epoch-scv", "Epoch Super Cassette Vision", "SuperCassetteVision_MiSTer"),
    "SGB": ("nintendo-sgb", "Super Game Boy", "SGB_MiSTer"),
    "SGIIndy": ("silicon-graphics-indy", "Silicon Graphics Indy", "SGIIndy_MiSTer"),
    "SNES": ("nintendo-snes", "Super NES / Super Famicom", "SNES_MiSTer"),
    "SVI328": ("spectravideo", "Spectravideo SVI-328", "SVI328_MiSTer"),
    "Saturn": ("sega-saturn", "Sega Saturn", "Saturn_MiSTer"),
    "SharpMZ2500": ("mz2500", "Sharp MZ-2500", "SharpMZ2500_MiSTer"),
    "SharpX1": ("sharp-x1", "Sharp X1", "SharpX1_Mister"),
    "SonySMC777": ("sony-smc-777", "Sony SMC-777", "SonySMC777_MiSTer"),
    "Studio-II": ("rca-studio-ii", "RCA Studio II", "StudioII_MiSTer"),
    "Sun-2": ("sun-2", "Sun-2", "Sun-2_MiSTer"),
    "Sun-3": ("sun-3", "Sun-3", "Sun-3_MiSTer"),
    "SunSparcStation": ("sun-sparcstation", "Sun SPARCstation", "SunSparcStation20_MiSTer"),
    "SuperAcan": ("supracan", "Funtech Super A'Can", "SuperACan_MiSTer"),
    "TGFX16-CD": ("nec-pc-engine-cd", "PC Engine CD / TurboGrafx-CD", "TurboGrafx16_MiSTer"),
    "TI-99_4A": ("ti99", "Texas Instruments TI-99/4A", "TI-99_4A_MiSTer"),
    "VG5000": ("philips-vg5k", "Philips VG 5000", "VG5000_MiSTer"),
    "VideoBrain": ("videobrain", "VideoBrain Family Computer", "VideoBrain_MiSTer"),
    "WonderSwan": ("wonderswan", "Bandai WonderSwan", "WonderSwan_MiSTer"),
    "WonderSwanColor": ("wonderswan-color", "Bandai WonderSwan Color", "WonderSwan_MiSTer"),
}


def parse_db(raw: str) -> dict[str, dict]:
    """Return every installable file entry of the database, keyed by path.

    Entries listed under archives are inlined: the Downloader extracts them
    from a remote ZIP, and their hash describes the extracted member.
    """
    data = json.loads(raw)
    entries: dict[str, dict] = dict(data.get("files", {}))
    for archive in data.get("archives", {}).values():
        inline = archive.get("summary_inline", {}).get("files", {})
        entries.update(inline)
    if not entries:
        raise ValueError("no file entries found in bios_db.json")
    return entries


def system_of(path: str) -> str:
    """Return the core folder a database path belongs to."""
    remainder = path[len(DB_ROOT):] if path.startswith(DB_ROOT) else path
    return remainder.split("/", 1)[0]


def _system_fields(req: BiosRequirement) -> dict:
    _, display, repo = SYSTEM_MAP[req.native_id or ""]
    fields: dict = {"native_id": req.native_id, "name": display}
    if repo:
        fields["docs"] = f"https://github.com/MiSTer-devel/{repo}"
    return fields


class Scraper(BaseScraper):
    """Scraper for the MiSTer BiosDB database."""

    def __init__(self, url: str | None = None) -> None:
        # The database is published on the db branch: the commit read is recorded.
        if url is None:
            url = SOURCE_URL.format(rev=fetch_branch_head(BIOSDB_REPO, "db"))
        super().__init__(url=url)

    def _fetch_raw(self) -> str:
        """Fetch bios_db.json.zip and return the JSON it contains."""
        if self._raw_data is not None:
            return self._raw_data
        with zipfile.ZipFile(io.BytesIO(fetch_bytes(self.url))) as archive:
            self._raw_data = archive.read(DB_MEMBER).decode("utf-8")
        return self._raw_data

    def validate_format(self, raw_data: str) -> bool:
        """Validate the BiosDB database format."""
        data = json_object(raw_data)
        if data is None or data.get("db_id") != "bios_db":
            return False
        files = data.get("files")
        if not isinstance(files, dict) or not files:
            return False
        return all(
            isinstance(entry.get("hash"), str) and isinstance(entry.get("size"), int)
            for entry in files.values()
        )

    def fetch_requirements(self) -> list[BiosRequirement]:
        """Parse bios_db.json and return BIOS requirements."""
        raw = self._fetch_raw()
        if not self.validate_format(raw):
            raise ValueError("bios_db.json format validation failed")

        entries = parse_db(raw)
        unlisted = sorted({system_of(path) for path in entries} - set(SYSTEM_MAP))
        if unlisted:
            raise ValueError(
                "the BiosDB names core folders SYSTEM_MAP has no id for: " + ", ".join(unlisted)
            )
        requirements = []
        for path, entry in sorted(entries.items()):
            folder = system_of(path)
            system, _, _ = SYSTEM_MAP[folder]
            destination = path[len(DB_ROOT):] if path.startswith(DB_ROOT) else path
            requirements.append(
                BiosRequirement(
                    name=destination.rsplit("/", 1)[-1],
                    system=system,
                    md5=entry["hash"],
                    size=entry.get("size"),
                    destination=destination,
                    required=True,
                    native_id=folder,
                )
            )
        return requirements

    def generate_platform_yaml(self) -> dict:
        """Build the MiSTer FPGA platform configuration."""
        data = json.loads(self._fetch_raw())
        systems = systems_from_requirements(self.fetch_requirements(), _system_fields)

        # The BiosDB has no release: the date it was built is the only
        # version the list carries, and the manifest needs one.
        timestamp = data.get("timestamp")
        if not isinstance(timestamp, (int, float)):
            raise RuntimeError(f"{self.url}: the BiosDB records no timestamp")
        released = datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%d")

        return {
            "platform": "MiSTer FPGA",
            "version": released,
            "homepage": "https://misterfpga.org",
            "source": self.url,
            "base_destination": "games",
            "hash_type": "md5",
            "verification_mode": "md5",
            "cores": [],
            "systems": dict(sorted(systems.items())),
        }


def main() -> None:
    """Entry point."""
    from .base_scraper import scraper_cli

    scraper_cli(Scraper, "Scrape MiSTer FPGA BIOS requirements")


if __name__ == "__main__":
    main()
