"""Step 5 as separate commands: each comparison in a process of its own, rerun alone if it is killed."""

from __future__ import annotations

import sys

from core.paths import PLATFORMS_DIR
from model.registry import list_release_pack_platforms
from orchestrate.consistency import check_consistency, check_pack_destinations
from orchestrate.emulatorpacks import check_emulator_packs
from orchestrate.narrowed import check_narrowed_packs
from orchestrate.splitcheck import check_split_packs

# In the order the run compares them, the quick ones first.
PARTS = ("counts", "destinations", "emulator-packs", "narrowed-packs", "split-packs")
# The parts that read what verify and the build recorded.
READS_RECORDS = frozenset({"counts", "destinations"})


def part_command(part: str, destinations_file: str, counts_file: str, full: bool) -> list[str]:
    """The command that runs one comparison."""
    cmd = [sys.executable, "scripts/check_consistency.py", "--part", part]
    if part in READS_RECORDS:
        cmd += ["--destinations", destinations_file, "--counts", counts_file]
    elif full and part != "split-packs":
        cmd.append("--full-narrowings")
    return cmd


def compare_part(part: str, destinations_file: str, counts_file: str, full: bool) -> bool:
    """Run one comparison and print it. Returns whether both sides agree."""
    if part == "counts":
        return check_consistency(
            destinations_file, counts_file, set(list_release_pack_platforms(PLATFORMS_DIR)),
        )
    if part == "destinations":
        # Counts can agree while the paths differ, both ways at once.
        return check_pack_destinations(destinations_file, counts_file)
    if part == "emulator-packs":
        return check_emulator_packs(full=full)
    if part == "narrowed-packs":
        return check_narrowed_packs(full=full)
    if part == "split-packs":
        return check_split_packs()
    raise ValueError(f"unknown comparison {part}")
