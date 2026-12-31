#!/usr/bin/env python3
"""Compare what verify reports with what the packs hold (pipeline step 5).

Usage:
    python scripts/check_consistency.py --part emulator-packs
    python scripts/check_consistency.py --part narrowed-packs --full-narrowings
    python scripts/check_consistency.py --part counts --destinations d.json --counts c.json
"""

from __future__ import annotations

import argparse

from orchestrate.parts import PARTS, READS_RECORDS, compare_part
from orchestrate.runner import enter_repo_root


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(allow_abbrev=False, description=__doc__.splitlines()[0])
    parser.add_argument("--part", choices=PARTS, required=True, help="the comparison to run")
    parser.add_argument("--destinations", default="",
                        help="record written by verify.py --destinations "
                             "(counts and destinations)")
    parser.add_argument("--counts", default="",
                        help="record written by generate_pack.py --counts "
                             "(counts and destinations)")
    parser.add_argument("--full-narrowings", action="store_true",
                        help="compare every region, target and system, not a sample "
                             "(emulator-packs and narrowed-packs)")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    records = bool(args.destinations), bool(args.counts)
    if args.part in READS_RECORDS:
        if not all(records):
            parser.error(f"--part {args.part} needs --destinations and --counts")
    elif any(records):
        parser.error(f"--part {args.part} reads no --destinations or --counts")
    if args.full_narrowings and args.part not in ("emulator-packs", "narrowed-packs"):
        parser.error(f"--part {args.part} has no --full-narrowings")
    enter_repo_root()
    ok = compare_part(args.part, args.destinations, args.counts, args.full_narrowings)
    return 0 if ok else 1


if __name__ == "__main__":
    from core.cli import run_cli

    run_cli(main)
