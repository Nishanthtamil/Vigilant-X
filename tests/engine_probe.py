"""Run every engine on its own over a corpus, built with the given flags. Runs inside the
vigilant-x Docker image (see test_engines_integration.py), prints JSON:
[{engine, file, line, function, kind, verdict, reason}]."""

from __future__ import annotations

import json
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from vigilant.engines.base import Engine, FunctionTask
from vigilant.engines.cone import cone_of
from vigilant.engines.esbmc import EsbmcEngine
from vigilant.engines.ikos import IkosEngine
from vigilant.frontend.facts import Function
from vigilant.pipeline import analyze


def main(corpus: Path, flags: list[str]) -> None:
    files = sorted(corpus.glob("*.c"))
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp, "compile_commands.json")
        db.write_text(json.dumps([
            {"directory": str(corpus), "file": f.name,
             "arguments": ["cc", *flags, "-c", f.name]} for f in files]))
        analysis = analyze(db, corpus)
    if not analysis.summary()["coverage_complete"]:
        sys.exit("corpus does not compile")
    by_usr = {f.usr: f for f in analysis.facts.functions}
    engines: list[Engine] = [IkosEngine(), EsbmcEngine()]

    def one(job: tuple[Engine, Function]) -> list[dict[str, object]]:
        engine, fn = job
        obls = tuple(o for o in analysis.obligations if o.function_usr == fn.usr)
        unit = next(u for u in analysis.units if u.file.name == Path(fn.unit).name)
        task = FunctionTask(fn, obls, unit, corpus, cone_of(fn, analysis.graph, by_usr))
        return [{"engine": engine.name, "file": o.location.file, "line": o.location.line,
                 "function": fn.name, "kind": o.kind.value, "verdict": r.verdict.value,
                 "reason": next((a.detail for a in r.assumptions
                                 if a.kind == "unknown-reason"), "")}
                for o, r in zip(obls, engine.run(task, 60), strict=True)]

    jobs = [(e, f) for e in engines for f in analysis.facts.functions]
    with ThreadPoolExecutor(max_workers=4) as pool:
        rows = [r for rs in pool.map(one, jobs) for r in rs]
    print(json.dumps(rows))


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), sys.argv[2:] or ["-std=gnu11"])
