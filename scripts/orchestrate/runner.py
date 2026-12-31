"""Each step's command, run from the repository root with its output echoed as it comes."""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import time
from pathlib import Path
from typing import Iterator

from core.hostguard import SHELL_SEGFAULT, host_misread
from core.paths import REPO_ROOT
from orchestrate.journal import Journal
from orchestrate.labels import step_title


# A signal someone or the kernel sent on purpose: stopped by hand, or killed
# for the memory a second try would ask for again.
NOT_RERUN = frozenset({-signal.SIGINT, -signal.SIGTERM, -signal.SIGKILL, -signal.SIGHUP})


class Run:
    """What the current run records about its commands."""

    journal: Journal | None = None
    reruns: list[str] = []


def pack_output_dir(typed: str | None) -> str:
    """The pack directory as an absolute path.

    Every step runs from the repository root, while the lock and the purge
    of stale packs ran here, against the caller's directory: started from
    scripts/, the run locked and purged scripts/dist/ and wrote its packs to
    dist/. A directory the caller typed is read from where they typed it.
    """
    if typed is None:
        return str(REPO_ROOT / "dist")
    return str(Path(typed).resolve())


def enter_repo_root() -> None:
    """Move the run to the repository root, where every step reads its inputs.

    The child steps already ran there, while the steps run in this process
    read platforms/, database.json and bios/ from the caller's directory:
    started from scripts/, the offline refusal found no registry and stayed
    silent, verify held no data directory, and step 5 stopped on a missing
    registry after every pack was built. Called once the typed
    --output-dir is resolved, since that one is read from where it was typed.
    """
    os.chdir(REPO_ROOT)


@contextlib.contextmanager
def at_repo_root() -> Iterator[None]:
    """Run the block from the repository root, then go back to the caller's directory."""
    previous = os.getcwd()
    os.chdir(REPO_ROOT)
    try:
        yield
    finally:
        os.chdir(previous)


def run(cmd: list[str], label: str) -> tuple[bool, str]:
    """Run a command, echoing its output as it comes. Returns (success, output).

    A command the last run finished is kept under --resume. One the
    interpreter died in is run once more: a step that merely fails is not,
    and one that dies twice has failed.

    The output used to be captured and printed when the step ended, stderr
    after stdout: a twenty-minute pack build showed nothing, and a warning
    landed far from the line it was about. One stream, read line by line.
    """
    title = step_title(label)
    journal = Run.journal
    if already_done(cmd, label) and journal is not None:
        journal.keep()
        print(f"\n--- {title}: KEPT from the last run ---", flush=True)
        return True, ""
    code, output = _attempt(cmd, title)
    if code not in NOT_RERUN and host_misread(code, output):
        cause = "a crash" if code < 0 or code == SHELL_SEGFAULT else "an interpreter error"
        print(f"--- {title}: exit {code}, {cause}, running it once more ---", flush=True)
        Run.reruns.append(title)
        code, output = _attempt(cmd, title)
    if journal is not None:
        journal.finished(cmd, label, code == 0)
    return code == 0, output


def already_done(cmd: list[str], label: str) -> bool:
    """Whether run() would keep this command from the last run."""
    return Run.journal is not None and Run.journal.holds(cmd, label)


def _attempt(cmd: list[str], title: str) -> tuple[int, str]:
    """Run a command once, echoing its output. Returns its exit code and output."""
    print(f"\n--- {title} ---", flush=True)
    start = time.monotonic()
    lines: list[str] = []
    with subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        # Node's compile cache lands in /tmp, a 4 GB tmpfs here: the site
        # build filled it to 3.4 GB across a day of pipeline runs.
        cwd=str(REPO_ROOT),
        env={**os.environ, "PYTHONUNBUFFERED": "1", "NODE_DISABLE_COMPILE_CACHE": "1"},
    ) as proc:
        for line in proc.stdout or ():
            lines.append(line)
            print(line, end="", flush=True)
        returncode = proc.wait()
    elapsed = time.monotonic() - start

    ok = returncode == 0
    print(f"--- {title}: {'OK' if ok else 'FAILED'} ({elapsed:.1f}s) ---")
    return returncode, "".join(lines)
