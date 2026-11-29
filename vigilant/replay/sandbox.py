"""
vigilant/replay/sandbox.py
───────────────────────────
Compiles and runs a replay test inside the Docker sandbox under sanitizers.

This is the only component that can turn a CANDIDATE into a VERIFIED_BUG
(the kind + location match itself lives in the replay stage, Phase 3).

- Compiler matrix: Clang -O0 and GCC -O0, both with ASan+UBSan (MSan, Clang
  only, for uninitialised reads).
- Repo mounted read-only, no network, memory capped, host-side timeout.
- Infrastructure failures are reported as such, never as "no crash".
"""

from __future__ import annotations

import logging
import re
import shlex
import tempfile
import uuid
from pathlib import Path

from vigilant.config import get_settings
from vigilant.models import ObligationKind, ReplayTest, SandboxResult, SourceLocation

logger = logging.getLogger(__name__)

# Order matters: specific patterns before generic SUMMARY lines.
CRASH_PATTERNS: list[tuple[re.Pattern[str], str, str]] = [
    (re.compile(r"heap-use-after-free", re.I), "heap-use-after-free", "ASan"),
    (re.compile(r"use-after-free", re.I), "use-after-free", "ASan"),
    (re.compile(r"attempting double-free", re.I), "double-free", "ASan"),
    (re.compile(r"alloc-dealloc-mismatch", re.I), "alloc-dealloc-mismatch", "ASan"),
    (re.compile(r"heap-buffer-overflow", re.I), "heap-buffer-overflow", "ASan"),
    (re.compile(r"stack-buffer-overflow", re.I), "stack-buffer-overflow", "ASan"),
    (re.compile(r"global-buffer-overflow", re.I), "global-buffer-overflow", "ASan"),
    (re.compile(r"SEGV on unknown address", re.I), "segv", "ASan"),
    (re.compile(r"signed integer overflow", re.I), "signed-integer-overflow", "UBSan"),
    (re.compile(r"shift exponent|left shift of", re.I), "invalid-shift", "UBSan"),
    (re.compile(r"division by zero", re.I), "division-by-zero", "UBSan"),
    (re.compile(r"null pointer", re.I), "null-pointer", "UBSan"),
    (re.compile(r"use-of-uninitialized-value", re.I), "uninit-value", "MSan"),
    (re.compile(r"SUMMARY: UndefinedBehaviorSanitizer", re.I), "undefined-behavior", "UBSan"),
    (re.compile(r"SUMMARY: MemorySanitizer", re.I), "msan-error", "MSan"),
    (re.compile(r"SUMMARY: AddressSanitizer", re.I), "asan-error", "ASan"),
]

# UBSan:  file.cpp:12:5: runtime error: ...
_UBSAN_LOC = re.compile(r"^(?P<file>[^\s:]+):(?P<line>\d+):(?P<col>\d+): runtime error", re.M)
# ASan/MSan frame:  #0 0x... in func /repo/file.cpp:12:5
_FRAME_LOC = re.compile(
    r"#\d+\s+0x[0-9a-f]+ in \S+ (?P<file>/\S+?):(?P<line>\d+)(?::(?P<col>\d+))?"
)
_STACK = re.compile(r"(#\d+\s+0x[0-9a-f]+ in .+?)(?=\n#|\Z)", re.M | re.S)

_UBSAN_FLAGS = ["-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
_MSAN_FLAGS = ["-fsanitize=memory", "-fsanitize-memory-track-origins", "-fno-sanitize-recover=all"]


def compile_matrix(kind: ObligationKind) -> list[tuple[str, list[str]]]:
    """(compiler, sanitizer flags) pairs to try for an obligation kind."""
    if kind is ObligationKind.UNINIT_READ:
        return [("clang++", _MSAN_FLAGS)]
    return [("clang++", _UBSAN_FLAGS), ("g++", _UBSAN_FLAGS)]


def parse_output(raw_output: str, compiler: str) -> SandboxResult:
    """Classify sanitizer output. Pure function: no Docker needed."""
    for pattern, crash_type, sanitizer in CRASH_PATTERNS:
        if not pattern.search(raw_output):
            continue
        loc = None
        m = _UBSAN_LOC.search(raw_output) if sanitizer == "UBSan" else None
        m = m or _FRAME_LOC.search(raw_output)
        if m:
            loc = SourceLocation(
                file=m.group("file"), line=int(m.group("line")), column=int(m.group("col") or 0)
            )
        stack = _STACK.search(raw_output)
        return SandboxResult(
            crashed=True,
            crash_type=crash_type,
            sanitizer=sanitizer,
            crash_location=loc,
            compiler=compiler,
            stack_trace=(stack.group(0) if stack else raw_output)[:3000],
            raw_output=raw_output[:8000],
        )
    if re.search(r"\berror:\s", raw_output):
        return SandboxResult(compiler=compiler, compilation_error=raw_output[:4000],
                             raw_output=raw_output[:8000])
    return SandboxResult(compiler=compiler, raw_output=raw_output[:4000])


class SandboxRunner:
    def __init__(self, repo_path: Path) -> None:
        self.settings = get_settings()
        self.repo_path = repo_path
        self._client = None
        self._unavailable = ""
        try:
            import docker

            self._client = docker.from_env()
            self._client.images.get(self.settings.sandbox_image)
        except Exception as e:  # noqa: BLE001 — any failure means no sandbox
            self._unavailable = f"sandbox unavailable: {e}"
            logger.warning("SandboxRunner: %s", self._unavailable)

    @property
    def available(self) -> bool:
        return not self._unavailable

    def run(self, test: ReplayTest, kind: ObligationKind) -> list[SandboxResult]:
        """Run the test under every compiler in the matrix. One result each."""
        if not self.available:
            return [SandboxResult(infrastructure_error=self._unavailable)]
        results = []
        with tempfile.TemporaryDirectory(prefix="vigilant_replay_") as tmp:
            tmp_path = Path(tmp)
            (tmp_path / test.file_name).write_text(test.content)
            for compiler, san_flags in compile_matrix(kind):
                std = "-std=c++20" if compiler.endswith("++") else "-std=c17"
                compile_cmd = [compiler, std, "-O0", "-g", "-fno-omit-frame-pointer",
                               *san_flags, *test.extra_flags, test.file_name, "-o", "repro"]
                results.append(self._run_in_docker(tmp_path, compile_cmd, compiler))
        return results

    def _run_in_docker(
        self, tmp_path: Path, compile_cmd: list[str], compiler: str
    ) -> SandboxResult:
        assert self._client is not None
        script = f"{shlex.join(compile_cmd)} && ./repro"
        container = None
        try:
            container = self._client.containers.run(
                image=self.settings.sandbox_image,
                command=["/bin/bash", "-c", script],
                name=f"vigilant-replay-{uuid.uuid4().hex[:8]}",
                volumes={
                    str(self.repo_path): {"bind": "/repo", "mode": "ro"},
                    str(tmp_path): {"bind": "/workspace/build", "mode": "rw"},
                },
                working_dir="/workspace/build",
                mem_limit="1g",
                memswap_limit="1g",
                network_disabled=True,
                detach=True,
            )
            try:
                status = container.wait(timeout=self.settings.sandbox_timeout_seconds)
            except Exception:  # noqa: BLE001 — timeout
                container.kill()
                return SandboxResult(compiler=compiler, infrastructure_error="replay timed out")
            raw = container.logs(stdout=True, stderr=True).decode("utf-8", errors="replace")
            if status.get("StatusCode") == 127:  # compiler or binary missing in image
                return SandboxResult(compiler=compiler, raw_output=raw[:2000],
                                     infrastructure_error=f"command not found: {raw.strip()}")
            return parse_output(raw, compiler)
        except Exception as e:  # noqa: BLE001
            return SandboxResult(compiler=compiler, infrastructure_error=f"sandbox error: {e}")
        finally:
            if container is not None:
                try:
                    container.remove(force=True)
                except Exception:  # noqa: BLE001
                    pass
