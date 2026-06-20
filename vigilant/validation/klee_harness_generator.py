"""
vigilant/validation/klee_harness_generator.py
───────────────────────────────────────────────
Generates a C/C++ KLEE harness that:
  1. Includes the actual vulnerable function source from the repo
  2. Marks attacker-controlled inputs as klee_make_symbolic()
  3. Calls the real function, not a synthetic stub
  4. Compiles cleanly to LLVM bitcode with clang -emit-llvm
"""
from __future__ import annotations

import logging
import re
import subprocess
from pathlib import Path

from vigilant.llm_client import LLMClient
from vigilant.models import TaintPath, Vulnerability

logger = logging.getLogger(__name__)

_HARNESS_SYSTEM_PROMPT = """You are a KLEE symbolic execution expert writing
a C/C++ harness for symbolic execution.

Rules (non-negotiable):
- Include <klee/klee.h> as the first include
- Call the ACTUAL function shown in the code snippet, not a synthetic stub
- Mark all attacker-controlled inputs with klee_make_symbolic()
- The primary symbolic variable MUST be named "user_input"
- The harness must compile with:
  clang -emit-llvm -c -g -O0 -I/usr/local/include/klee
- Return ONLY valid C/C++ source code — no markdown, no explanation
- A main() function is required
- Do NOT use #include <iostream> or other C++ headers that KLEE cannot link
"""


class KLEEHarnessGenerator:

    def __init__(self, repo_path: Path, llm: LLMClient | None = None):
        self.repo_path = repo_path
        self.llm = llm or LLMClient()

    def generate(self, vuln: Vulnerability) -> tuple[str, bool]:
        """
        Returns (harness_source_code, used_real_code).
        used_real_code=True means the harness calls the actual repo function.
        used_real_code=False means real code could not be extracted.
        """
        path = vuln.taint_path
        real_source = self._extract_sink_function(path)
        prompt = self._build_prompt(path, vuln.summary, real_source)

        harness_code = self.llm.ask(
            system_prompt=_HARNESS_SYSTEM_PROMPT,
            user_prompt=prompt,
            temperature=0.1,
            max_tokens=2048,
        )
        harness_code = re.sub(r"```(?:cpp|c)?", "", harness_code).strip().strip("`")

        return harness_code, bool(real_source)

    def compile_to_bitcode(self, harness_source: str, output_dir: Path) -> Path | None:
        """
        Compile harness source to LLVM bitcode (.bc).
        Returns the .bc path on success, None on compile failure.
        """
        src_path = output_dir / "klee_harness.c"
        bc_path = output_dir / "klee_harness.bc"
        src_path.write_text(harness_source)

        result = subprocess.run(
            [
                "clang",
                "-emit-llvm", "-c", "-g", "-O0",
                "-I/usr/local/include",
                f"-I{self.repo_path}",
                "-o", str(bc_path),
                str(src_path),
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode != 0:
            logger.warning(
                "KLEEHarnessGenerator: bitcode compile failed:\n%s",
                result.stderr[:500],
            )
            return None
        return bc_path

    def _extract_sink_function(self, path: TaintPath) -> str:
        """Extract the actual sink function body from the repo source."""
        sink_file = self.repo_path / path.sink.file_path
        if not sink_file.exists():
            return ""
        try:
            lines = sink_file.read_text(errors="replace").splitlines()
            target = path.sink.line_number
            start = max(0, target - 30)
            end = min(len(lines), target + 30)
            numbered = "\n".join(
                f"{i + start + 1}: {l}" for i, l in enumerate(lines[start:end])
            )
            return numbered
        except Exception:
            return ""

    def _build_prompt(
        self, path: TaintPath, summary: str, real_source: str
    ) -> str:
        source_block = (
            f"Actual vulnerable code from the repository "
            f"({path.sink.file_path}, around line {path.sink.line_number}):\n"
            f"```c\n{real_source}\n```\n\n"
            f"Your harness MUST call the function shown above."
            if real_source
            else (
                "Could not extract source. Write a realistic harness for the "
                "vulnerability class described below."
            )
        )
        return f"""Vulnerability: {summary}

Taint source: {path.source.file_path}:{path.source.line_number}
  function: {path.source.function_name}

Taint sink: {path.sink.file_path}:{path.sink.line_number}
  function: {path.sink.function_name}

{source_block}

Generate a KLEE harness that marks the attacker-controlled input as symbolic
and calls the sink function so KLEE can explore all paths to the dangerous operation."""
