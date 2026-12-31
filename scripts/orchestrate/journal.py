"""What a run has finished: the record --resume reads to start again where the last run stopped."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

from core.artifacts import write_text_atomic
from core.paths import REPO_ROOT
from orchestrate.labels import key_of_label

# Files the steps write and git tracks. They are checked as the output of the
# step that writes them, never as an input: a run cut while it wrote install/
# would otherwise refuse to resume for its own half-written files.
WRITTEN = (
    "database.json", "retired.json", "derivable.json", "recipes/archives.json",
    "install/", "exports/", "README.md", "CONTRIBUTING.md",
)
# Trees only steps 7 to 8b read, which every resumed run runs again, and the tests.
NOT_READ = ("website/", "wiki/", "tests/")
# What the steps read and git ignores.
UNTRACKED_TREES = ("data", ".cache/large")
# The steps a resumed run always runs again: the pages they write are ignored
# by git and spread over website/, so nothing says they are all still there.
ALWAYS_RUN = frozenset({"generate_readme", "generate_site", "render_site"})


# The records step 5 compares, beside the journal.
VERIFY_RECORD = "verify-destinations.json"
COUNTS_RECORD = "pack-counts.json"
# What each step writes in the repository, a file or a whole folder. The steps
# whose output depends on the run are in Journal._written.
OUTPUTS = {
    "generate_db": ("database.json", "retired.json"),
    "provenance": ("derivable.json",),
    "romset_recipes": ("recipes/archives.json",),
    "export_native": ("exports",),
    "generate_target_manifests": ("install/targets",),
    "games_index": ("install/games",),
}


def _files(path: Path) -> list[Path]:
    """A folder's files, or the path itself."""
    return [p for p in path.rglob("*") if p.is_file()] if path.is_dir() else [path]


def _stamp(path: Path, root: Path) -> str:
    """One line naming a file, its size and its last write."""
    name = path.relative_to(root).as_posix() if path.is_relative_to(root) else str(path)
    try:
        info = path.stat()
    except OSError:
        return f"{name} absent"
    return f"{name} {info.st_size} {info.st_mtime_ns}"


def _digest(paths: list[Path], root: Path) -> str:
    lines = sorted(_stamp(path, root) for path in paths)
    return hashlib.sha256("\n".join(lines).encode("utf-8", "surrogateescape")).hexdigest()


def _listed(root: Path, *options: str) -> list[str]:
    out = subprocess.run(["git", "ls-files", "-z", *options], cwd=root, check=True,
                         capture_output=True).stdout
    return [name.decode("utf-8", "surrogateescape") for name in out.split(b"\0") if name]


def input_state(root: Path) -> str:
    """A digest of every file the steps read, by size and last write.

    The committed and new files, the release assets git ignores under bios/,
    and the trees fetched into data/ and .cache/large/.
    """
    names = set(_listed(root, "-c", "-o", "--exclude-standard"))
    names.update(_listed(root, "-o", "-i", "--exclude-standard", "--", "bios"))
    paths = [root / name for name in names if not name.startswith(WRITTEN + NOT_READ)]
    for tree in UNTRACKED_TREES:
        # A lock file is written by every reader of a tree.
        paths += [p for p in (root / tree).rglob("*") if p.is_file() and p.suffix != ".lock"]
    return _digest(paths, root)


class Journal:
    """The commands a run finished, in order, with the state of what each wrote.

    A resumed run keeps the leading commands that are the same, passed, and
    whose files are as they left them. The first one that is not ends the
    reuse: every command after it runs.
    """

    def __init__(self, directory: Path, output_dir: Path, root: Path = REPO_ROOT) -> None:
        self.directory = directory
        self.output_dir = output_dir
        self.root = root
        self.inputs = input_state(root)
        self.done: list[dict] = []
        self.kept = 0
        self._previous: list[dict] = []

    @property
    def _file(self) -> Path:
        return self.directory / "journal.json"

    def load(self) -> str:
        """Read the last run's record. Returns why nothing is resumed, "" when it is."""
        try:
            saved = json.loads(self._file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return "no interrupted run to resume"
        except (OSError, ValueError) as exc:
            return f"unreadable record of the last run ({exc})"
        if saved.get("inputs") != self.inputs:
            return "a file the steps read changed since the last run"
        self._previous = saved["done"]
        return "" if self._previous else "the last run finished no step"

    def _written(self, key: str | None) -> list[Path]:
        """The files a step writes, empty for a step that only reports."""
        if key == "verify":
            return [self.directory / VERIFY_RECORD]
        if key == "generate_packs":
            return [*self.output_dir.glob("*.zip"), self.directory / COUNTS_RECORD]
        if key == "generate_truth":
            return list((self.output_dir / "truth").rglob("*.yml"))
        install = self.root / "install"
        if key == "generate_manifests":
            return [path for path in install.rglob("*.json")
                    if path.relative_to(install).parts[0] not in ("targets", "games")]
        return [path for name in OUTPUTS.get(key or "", ()) for path in _files(self.root / name)]

    def holds(self, cmd: list[str], label: str) -> bool:
        """Whether the last run finished this command and its files are intact."""
        key = key_of_label(label)
        at = len(self.done)
        if key in ALWAYS_RUN or self.kept != at or at >= len(self._previous):
            return False
        entry = self._previous[at]
        return entry["cmd"] == cmd and entry["wrote"] == _digest(self._written(key), self.root)

    def keep(self) -> None:
        """Take the next command from the last run's record instead of running it."""
        self.done.append(self._previous[len(self.done)])
        self.kept += 1
        self._save()

    def finished(self, cmd: list[str], label: str, ok: bool) -> None:
        """Record a command that ran. One that failed is never kept."""
        wrote = _digest(self._written(key_of_label(label)), self.root) if ok else ""
        self.done.append({"cmd": cmd if ok else [], "wrote": wrote})
        self._save()

    def _save(self) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        write_text_atomic(self._file, json.dumps({"inputs": self.inputs, "done": self.done}))

    def clear(self) -> None:
        """Forget a run that passed: there is nothing left to resume."""
        self._file.unlink(missing_ok=True)


def open_journal(directory: Path, output_dir: Path, resume: bool) -> Journal | None:
    """The run's record, None when git cannot list the inputs it depends on."""
    try:
        journal = Journal(directory, output_dir)
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"This run cannot be resumed: git did not list the inputs ({exc})")
        return None
    if resume:
        refusal = journal.load()
        print(f"Starting from step 0: {refusal}" if refusal else "Resuming the last run")
    return journal
