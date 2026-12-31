"""A pipeline step the interpreter dies in runs once more, and --resume starts
again where the last run stopped."""

from __future__ import annotations

import tests

import contextlib
import io
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from orchestrate import journal, labels, parts, results, runner

REPO_ROOT = Path(__file__).resolve().parent.parent
GENERATE_DB = labels.STEP_LABELS["generate_db"]
PROVENANCE = labels.STEP_LABELS["provenance"]
IDENTITY = labels.STEP_LABELS["identity"]


class _Records(unittest.TestCase):
    """A scratch folder, and no record left on the runner."""

    def setUp(self) -> None:
        self.root = tests.scratch_dir(self)
        for name, value in (("journal", None), ("reruns", [])):
            patcher = mock.patch.object(runner.Run, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def run_step(self, cmd: list[str], label: str = IDENTITY) -> tuple[bool, str]:
        """run(), and what it printed."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            ok, _ = runner.run(cmd, label)
        return ok, out.getvalue()

    def script(self, body: str) -> list[str]:
        """A command that counts its runs in the file `runs`, then does *body*."""
        return [sys.executable, "-c", (
            "import os, signal, sys\n"
            f"runs = {str(self.root / 'runs')!r}\n"
            "open(runs, 'a').write('x')\n"
            "first = os.path.getsize(runs) == 1\n" + body)]

    @property
    def runs(self) -> int:
        return (self.root / "runs").stat().st_size


class ACrashedStepRunsOnceMore(_Records):
    """Six segfaults in a day each cost the whole run."""

    def test_a_segfault_is_run_again_and_named(self) -> None:
        ok, text = self.run_step(self.script("if first: os.kill(os.getpid(), signal.SIGSEGV)"))
        self.assertTrue(ok)
        self.assertEqual(self.runs, 2)
        self.assertIn("a crash, running it once more", text)
        self.assertEqual(runner.Run.reruns, [labels.step_title(IDENTITY)])

    def test_two_crashes_are_a_failure(self) -> None:
        ok, _ = self.run_step(self.script("os.kill(os.getpid(), signal.SIGSEGV)"))
        self.assertFalse(ok)
        self.assertEqual(self.runs, 2)

    def test_a_step_that_fails_is_not_run_again(self) -> None:
        ok, _ = self.run_step(self.script("sys.exit(1)"))
        self.assertFalse(ok)
        self.assertEqual(self.runs, 1)

    def test_a_step_stopped_on_purpose_is_not_run_again(self) -> None:
        for name in ("SIGTERM", "SIGKILL"):
            with self.subTest(signal=name):
                (self.root / "runs").unlink(missing_ok=True)
                ok, _ = self.run_step(self.script(f"os.kill(os.getpid(), signal.{name})"))
                self.assertFalse(ok)
                self.assertEqual(self.runs, 1)

    def test_the_summary_names_the_step(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            results.print_summary(results.StepResults(0.0), 0.0, True,
                                  kept=3, reruns=["3a file identity"])
        self.assertIn("ran twice after a crash: 3a file identity", out.getvalue())
        self.assertIn("3 commands kept from the last run", out.getvalue())


class ResumeKeepsWhatIsStillTrue(_Records):
    def setUp(self) -> None:
        super().setUp()
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        subprocess.run(["git", "init", "-q", str(self.root)], check=True, env=env)
        (self.root / ".gitignore").write_text("tmp/\ndist/\nruns\nbios/big.bin\n")
        (self.root / "bios").mkdir()
        (self.root / "bios" / "big.bin").write_text("asset")
        (self.root / "profile.yml").write_text("a: 1\n")

    def journal(self) -> journal.Journal:
        return journal.Journal(self.root / "tmp", self.root / "dist", self.root)

    def writes(self, name: str) -> list[str]:
        return self.script(f"open({str(self.root / name)!r}, 'w').write('made')")

    def interrupted(self) -> list[tuple[list[str], str]]:
        """A run that finished two steps and failed the third."""
        steps = [(self.writes("database.json"), GENERATE_DB),
                 (self.writes("derivable.json"), PROVENANCE)]
        runner.Run.journal = self.journal()
        for cmd, label in steps:
            self.assertTrue(self.run_step(cmd, label)[0])
        self.assertFalse(self.run_step(self.script("sys.exit(1)"))[0])
        (self.root / "runs").unlink()
        return steps

    def resume(self) -> str:
        runner.Run.journal = self.journal()
        return runner.Run.journal.load()

    def test_the_finished_steps_are_kept_and_the_failed_one_runs(self) -> None:
        steps = self.interrupted()
        self.assertEqual(self.resume(), "")
        for cmd, label in steps:
            ok, text = self.run_step(cmd, label)
            self.assertTrue(ok)
            self.assertIn("KEPT from the last run", text)
        self.assertFalse((self.root / "runs").exists())
        self.run_step(self.script("sys.exit(0)"))
        self.assertEqual(self.runs, 1)

    def test_a_second_resume_still_knows_the_kept_steps(self) -> None:
        steps = self.interrupted()
        self.resume()
        self.run_step(*steps[0])
        self.assertEqual(self.resume(), "")
        self.assertTrue(runner.already_done(*steps[0]))

    def test_a_changed_input_starts_from_the_beginning(self) -> None:
        for name in ("profile.yml", "bios/big.bin", "new.yml"):
            with self.subTest(file=name):
                steps = self.interrupted()
                (self.root / name).write_text("changed since")
                self.assertIn("changed since the last run", self.resume())
                self.assertFalse(runner.already_done(*steps[0]))

    def test_a_changed_output_ends_the_reuse_there(self) -> None:
        steps = self.interrupted()
        (self.root / "database.json").write_text("cut")
        self.assertEqual(self.resume(), "")
        for cmd, label in steps:
            self.assertNotIn("KEPT", self.run_step(cmd, label)[1])

    def test_another_command_ends_the_reuse_there(self) -> None:
        steps = self.interrupted()
        self.resume()
        self.assertNotIn("KEPT", self.run_step([*steps[0][0], "--target"], GENERATE_DB)[1])
        self.assertNotIn("KEPT", self.run_step(*steps[1])[1])

    def test_a_run_that_passed_leaves_nothing_to_resume(self) -> None:
        self.interrupted()
        self.journal().clear()
        self.assertEqual(self.resume(), "no interrupted run to resume")

    def test_the_pages_are_always_written_again(self) -> None:
        label = labels.STEP_LABELS["generate_site"]
        runner.Run.journal = self.journal()
        cmd = self.script("sys.exit(0)")
        self.run_step(cmd, label)
        self.resume()
        self.assertFalse(runner.already_done(cmd, label))


class TheCommandsRefuseWhatTheyWouldDrop(unittest.TestCase):
    def refused(self, *cmd: str) -> str:
        done = subprocess.run([sys.executable, *cmd], cwd=REPO_ROOT, capture_output=True,
                              text=True, timeout=120, check=False)
        self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
        return done.stderr

    def test_resume_needs_an_offline_run_with_packs(self) -> None:
        self.assertIn("--resume needs --offline", self.refused("scripts/pipeline.py", "--resume"))
        self.assertIn("--skip-packs", self.refused(
            "scripts/pipeline.py", "--offline", "--resume", "--skip-packs"))

    def test_a_comparison_takes_only_what_it_reads(self) -> None:
        script = "scripts/check_consistency.py"
        self.assertIn("needs --destinations", self.refused(script, "--part", "counts"))
        self.assertIn("reads no", self.refused(script, "--part", "split-packs", "--counts", "x"))
        self.assertIn("has no --full-narrowings", self.refused(
            script, "--part", "split-packs", "--full-narrowings"))

    def test_each_part_has_a_command_the_script_accepts(self) -> None:
        import check_consistency

        for part in parts.PARTS:
            for full in (False, True):
                cmd = parts.part_command(part, "d.json", "c.json", full)
                args = check_consistency.build_parser().parse_args(cmd[2:])
                self.assertEqual(args.part, part)
                self.assertEqual(
                    args.full_narrowings, full and part in ("emulator-packs", "narrowed-packs"))


if __name__ == "__main__":
    unittest.main()
