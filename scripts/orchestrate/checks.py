"""Steps 5 and 6: verify against the packs it describes, then the packs' integrity."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from orchestrate import runner
from orchestrate.labels import STEP_LABELS, skip_notice, step_title
from orchestrate.parts import PARTS, part_command
from orchestrate.results import SKIPPED


def integrity_command(args: argparse.Namespace) -> list[str]:
    """Step 6: check the packs step 4 built, under the same expectation."""
    cmd = [
        sys.executable, "scripts/generate_pack.py", "--all", "--verify-packs",
        "--output-dir", args.output_dir,
    ]
    # Without the target a targeted run reported every system the target
    # removed as missing from a pack that was exactly right. Without
    # --all-variants the five narrowed packs were never opened, and an empty
    # _Platform pack passed.
    if args.target:
        cmd.extend(["--target", args.target])
    if args.all_variants:
        cmd.append("--all-variants")
    return cmd


def check_steps(
    args: argparse.Namespace,
    results: dict,
    *,
    pack_counts_file: str,
    destinations_file: str,
) -> bool:
    """Steps 5 and 6: verify against the packs, then the packs' integrity."""
    all_ok = True
    # Step 5: Consistency check. verify describes the full pack, and a run that
    # built only a reduced one (--source platform or truth) has nothing to
    # compare it with, and says so instead of failing on an empty parse.
    full_pack_built = args.source == "full" or args.all_variants
    # A build that wrote no record (skipped, or stopped before its counts)
    # has nothing to compare: step 4 already reports its own failure.
    packs_recorded = bool(pack_counts_file) and Path(pack_counts_file).stat().st_size > 0
    if packs_recorded and not full_pack_built:
        skip_notice("consistency", "no full pack built")
        results["consistency"] = SKIPPED
    elif packs_recorded:
        # Each comparison in a process of its own. Run in this one, a crash of
        # the interpreter in the last of them lost the whole run.
        ok = True
        for part in PARTS:
            equal, _ = runner.run(
                part_command(part, destinations_file, pack_counts_file, args.full_narrowings),
                f"{STEP_LABELS['consistency']} ({part})",
            )
            ok = equal and ok
        print(
            f"--- {step_title(STEP_LABELS['consistency'])}, counts and paths: "
            f"{'OK' if ok else 'FAILED'} ---"
        )
        results["consistency"] = ok
        all_ok = all_ok and ok
    else:
        skip_notice("consistency")
        results["consistency"] = SKIPPED

    # Step 6: Pack integrity (extract + hash verification)
    if not args.skip_packs and not full_pack_built:
        # The check reads the full pack's name, while a reduced pack holds fewer
        # files than the platform declares by design.
        skip_notice("pack_integrity", "no full pack built")
        results["pack_integrity"] = SKIPPED
    elif not args.skip_packs:
        ok, _ = runner.run(integrity_command(args), STEP_LABELS["pack_integrity"])
        results["pack_integrity"] = ok
        all_ok = all_ok and ok
    else:
        skip_notice("pack_integrity", "--skip-packs")
        results["pack_integrity"] = SKIPPED
    return all_ok
