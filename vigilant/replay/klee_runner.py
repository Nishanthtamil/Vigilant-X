"""
vigilant/replay/klee_runner.py (optional; seeding/test generation only)
────────────────────────────────────
Runs KLEE inside a Docker container on a compiled .bc file and
parses witness outputs from the KLEE test case format (.ktest).
"""
from __future__ import annotations

import logging
import struct
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)


@dataclass
class KLEEResult:
    found_witness: bool
    witness_hex: str             # hex-encoded bytes of the witness input
    witness_description: str
    ktest_path: str | None
    stderr: str


class KLEERunner:
    """Runs KLEE inside the sandbox container and parses witness outputs."""

    KLEE_IMAGE = "klee/klee:3.0"
    DEFAULT_TIMEOUT_SECONDS = 60

    def __init__(self, repo_path: Path, timeout: int = DEFAULT_TIMEOUT_SECONDS):
        self.repo_path = repo_path
        self.timeout = timeout

    def run(self, bitcode_path: Path, symbolic_var_name: str = "user_input") -> KLEEResult:
        """Run KLEE on a .bc file and return the first witness found."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bc_in_tmp = tmp / bitcode_path.name
            bc_in_tmp.write_bytes(bitcode_path.read_bytes())

            cmd = [
                "docker", "run", "--rm",
                "--network=none",
                "--memory=2g",
                "-v", f"{tmpdir}:/work",
                self.KLEE_IMAGE,
                "klee",
                f"--max-time={self.timeout}s",
                "--output-dir=/work/klee-out",
                "--emit-all-errors",
                "--only-output-states-covering-new",
                f"/work/{bitcode_path.name}",
            ]

            try:
                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout + 30,
                )
            except subprocess.TimeoutExpired:
                return KLEEResult(
                    found_witness=False,
                    witness_hex="",
                    witness_description="KLEE timed out — no witness within budget",
                    ktest_path=None,
                    stderr="timeout",
                )
            except FileNotFoundError:
                return KLEEResult(
                    found_witness=False,
                    witness_hex="",
                    witness_description="Docker not available",
                    ktest_path=None,
                    stderr="docker not found",
                )

            klee_out = tmp / "klee-out"
            if not klee_out.exists():
                return KLEEResult(
                    found_witness=False,
                    witness_hex="",
                    witness_description="KLEE produced no output directory",
                    ktest_path=None,
                    stderr=result.stderr[-1000:],
                )

            all_ktests = list(klee_out.glob("*.ktest"))

            if not all_ktests:
                return KLEEResult(
                    found_witness=False,
                    witness_hex="",
                    witness_description="No witness produced within time budget",
                    ktest_path=None,
                    stderr=result.stderr[-1000:],
                )

            witness_hex = self._parse_ktest(all_ktests[0], symbolic_var_name)
            witness_bytes = bytes.fromhex(witness_hex) if witness_hex else b""

            return KLEEResult(
                found_witness=True,
                witness_hex=witness_hex,
                witness_description=f"Concrete exploit input: {witness_bytes!r}",
                ktest_path=str(all_ktests[0]),
                stderr=result.stderr[-1000:],
            )

    def _parse_ktest(self, ktest_path: Path, var_name: str) -> str:
        """
        Parse KLEE's binary .ktest format and extract the named symbolic variable.
        .ktest format: magic(5) + version(u32) + n_args(u32) + args
                       + n_objects(u32) + [name_len(u32) + name + data_len(u32) + data]*
        Returns hex-encoded bytes of the named variable, or first variable if not found.
        """
        data = ktest_path.read_bytes()
        try:
            if data[:5] != b"KTEST":
                return data.hex()[:128]

            offset = 5
            _version = struct.unpack_from(">I", data, offset)[0]
            offset += 4
            n_args = struct.unpack_from(">I", data, offset)[0]
            offset += 4
            for _ in range(n_args):
                arg_len = struct.unpack_from(">I", data, offset)[0]
                offset += 4 + arg_len

            n_objects = struct.unpack_from(">I", data, offset)[0]
            offset += 4

            first_data = None
            for _ in range(n_objects):
                name_len = struct.unpack_from(">I", data, offset)[0]
                offset += 4
                name = data[offset:offset + name_len].decode("utf-8", errors="replace")
                offset += name_len
                data_len = struct.unpack_from(">I", data, offset)[0]
                offset += 4
                obj_data = data[offset:offset + data_len]
                offset += data_len

                if first_data is None:
                    first_data = obj_data
                if name == var_name:
                    return obj_data.hex()

            return (first_data or b"").hex()
        except Exception:
            return data.hex()[:128]
