"""Download the pinned benchmark toolchain and corpora into .tools/ (git-ignored).

    python -m bench.fetch

Versions are pinned here; results record the versions the tools report.
CodeQL is for benchmarking open-source corpora only (never bundled).
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
TOOLS = REPO / ".tools"

ESBMC = "https://github.com/esbmc/esbmc/releases/download/v8.8/esbmc-linux.zip"
INFER = ("https://github.com/meta/infer/releases/download/v1.3.0/"
         "infer-linux-x86_64-v1.3.0.tar.xz")
CODEQL = ("https://github.com/github/codeql-action/releases/download/"
          "codeql-bundle-v2.27.6/codeql-bundle-cpp-linux64.tar.zst")
SV_BENCHMARKS = "https://gitlab.com/sosy-lab/benchmarking/sv-benchmarks.git"
SV_TAG = "svcomp26"


def _download(url: str, dest: Path) -> None:
    print(f"downloading {url}", file=sys.stderr)
    with urllib.request.urlopen(url) as r, dest.open("wb") as f:  # noqa: S310 (pinned URLs)
        shutil.copyfileobj(r, f)


def _fetch_archive(url: str, target: Path) -> None:
    if target.exists():
        print(f"{target.relative_to(REPO)} exists; skipping", file=sys.stderr)
        return
    with tempfile.TemporaryDirectory(dir=TOOLS) as tmp:
        archive = Path(tmp) / url.rsplit("/", 1)[1]
        _download(url, archive)
        target.mkdir(parents=True)
        if archive.suffix == ".zip":
            with zipfile.ZipFile(archive) as z:
                z.extractall(target)
        elif archive.name.endswith(".tar.zst"):
            subprocess.run(["tar", "--zstd", "-xf", str(archive), "-C", str(target)], check=True)
        else:
            with tarfile.open(archive) as t:
                t.extractall(target, filter="data")
    if target.name == "esbmc":  # zip drops the executable bit
        for p in (target / "release" / "bin").iterdir():
            p.chmod(0o755)


def _fetch_svcomp() -> None:
    from bench.svcomp import SUBSET_DIRS

    dest = TOOLS / "sv-benchmarks"
    if not dest.exists():
        subprocess.run(["git", "clone", "-q", "--depth", "1", "--branch", SV_TAG,
                        "--filter=blob:none", "--sparse", SV_BENCHMARKS, str(dest)], check=True)
    subprocess.run(["git", "sparse-checkout", "set", "--no-cone", "/c/*.set",
                    "/c/properties/", "/README.md", "/LICENSE*", "/LICENSES/",
                    *(f"/c/{d}/" for d in SUBSET_DIRS)], cwd=dest, check=True)


def main() -> int:
    TOOLS.mkdir(exist_ok=True)
    _fetch_archive(ESBMC, TOOLS / "esbmc")
    _fetch_archive(INFER, TOOLS / "infer")
    _fetch_archive(CODEQL, TOOLS / "codeql")
    _fetch_svcomp()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
