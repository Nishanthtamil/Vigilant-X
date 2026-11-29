"""SV-COMP MemSafety subset (sv-benchmarks, tag svcomp26).

Fetched (sparse, shallow) into .tools/sv-benchmarks by `python -m bench.fetch`.
Only tasks with property valid-memsafety.prp are used. Ground truth is the
task's expected_verdict (+ subproperty when false).

Bug finders (cppcheck, CSA, Infer, CodeQL) cannot prove safety, so for them a
task gets verdict "false" if they emit a memory-safety warning, otherwise
"unknown". Only verifiers (ESBMC) can answer "true".
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
ROOT = REPO / ".tools" / "sv-benchmarks"
TAG = "svcomp26"
SUBSET_DIRS = (
    "array-memsafety", "array-memsafety-realloc", "memsafety", "memsafety-ext",
    "memsafety-ext2", "memsafety-ext3", "memsafety-cve", "memory-alloca",
    "list-simple", "heap-manipulation", "forester-heap", "memsafety-broom",
)
PROPERTY = "valid-memsafety.prp"


@dataclass(frozen=True)
class Task:
    task_id: str            # c/<dir>/<name>.yml, relative to ROOT
    input_file: str         # relative to ROOT
    expected: bool          # True = program is memory safe
    subproperty: str        # "valid-deref" | "valid-free" | "valid-memtrack" | ""
    data_model: str         # "ILP32" | "LP64"


def discover(root: Path = ROOT) -> list[Task]:
    tasks = []
    for d in SUBSET_DIRS:
        for yml in sorted((root / "c" / d).glob("*.yml")):
            spec = yaml.safe_load(yml.read_text())
            for prop in spec.get("properties", []):
                if Path(prop["property_file"]).name != PROPERTY:
                    continue
                inp = spec["input_files"]
                inp = inp[0] if isinstance(inp, list) else inp
                tasks.append(Task(
                    task_id=yml.relative_to(root).as_posix(),
                    input_file=(yml.parent / inp).relative_to(root).as_posix(),
                    expected=bool(prop["expected_verdict"]),
                    subproperty=str(prop.get("subproperty", "")),
                    data_model=str(spec.get("options", {}).get("data_model", "LP64")),
                ))
    return tasks


@dataclass
class TaskScore:
    tasks: int = 0
    correct_true: int = 0
    correct_false: int = 0          # violation found and the task really is unsafe
    correct_false_subprop: int = 0  # ... and the subproperty matched (verifiers only)
    wrong_true: int = 0             # claimed safe, task is unsafe (soundness failure)
    wrong_false: int = 0            # claimed a violation, task is safe (false alarm)
    unknown: int = 0
    error: int = 0                  # tool could not process the task

    def add(self, task: Task, verdict: str, subprop: str = "") -> None:
        self.tasks += 1
        if verdict == "true":
            if task.expected:
                self.correct_true += 1
            else:
                self.wrong_true += 1
        elif verdict == "false":
            if task.expected:
                self.wrong_false += 1
            else:
                self.correct_false += 1
                self.correct_false_subprop += subprop == task.subproperty
        elif verdict == "error":
            self.error += 1
        else:
            self.unknown += 1


def esbmc_subproperty(message: str) -> str:
    low = message.lower()
    if "forgotten memory" in low:
        return "valid-memtrack"
    if "free" in low:
        return "valid-free"
    return "valid-deref"
