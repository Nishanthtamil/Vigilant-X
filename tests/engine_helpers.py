"""Builders for engine tests: functions, obligations, cones and tasks."""

from __future__ import annotations

from pathlib import Path

from vigilant.engines.base import FunctionTask
from vigilant.engines.cone import Cone
from vigilant.frontend.compile_db import CompileUnit
from vigilant.frontend.facts import Function, GlobalVar
from vigilant.models import ObligationKind, SourceLocation
from vigilant.obligations.model import Obligation

DATA = Path(__file__).parent / "data"


def function(name: str = "f", *, file: str = "a.c", unit: str | None = None,
             usr: str | None = None, line: int = 1, is_main: bool = False,
             features: tuple[str, ...] = (), globals_: tuple[GlobalVar, ...] = (),
             function_hash: str | None = None) -> Function:
    return Function(usr=usr or f"c:@F@{name}", name=name, signature=f"int {name}(int)",
                    file=file, line=line, col=1, end_line=line + 10, ast_hash="a",
                    flags_hash="b", function_hash=function_hash or f"h-{name}",
                    unit=unit or file, externally_visible=True, is_main=is_main,
                    is_method=False, is_virtual=False, overrides=(), features=features,
                    calls=(), sites=(), globals=globals_)


def obligation(oid: str, kind: ObligationKind, line: int, *, fn: Function | None = None,
               file: str = "a.c", col: int = 1,
               statement: tuple[int, int] = (0, 0)) -> Obligation:
    fn = fn or function()
    return Obligation(id=oid, kind=kind, detail="", function_usr=fn.usr,
                      function_name=fn.name, function_hash=fn.function_hash,
                      location=SourceLocation(file=file, line=line, column=col),
                      statement=statement)


def cone(*usrs: str, external: tuple[str, ...] = (), out_of_unit: tuple[str, ...] = (),
         unresolved: int = 0, features: tuple[str, ...] = (),
         program_entry: bool = False) -> Cone:
    return Cone(functions=usrs or ("c:@F@f",), globals=(), external=external,
                out_of_unit=out_of_unit, unresolved_indirect=unresolved, features=features,
                program_entry=program_entry)


def task(fn: Function, obligations: tuple[Obligation, ...], *, root: Path = Path("/x"),
         args: tuple[str, ...] = ("cc", "-c", "a.c"), the_cone: Cone | None = None,
         ) -> FunctionTask:
    unit = CompileUnit(file=root / fn.unit, directory=root, arguments=args)
    return FunctionTask(function=fn, obligations=obligations, unit=unit, root=root,
                        cone=the_cone or cone(fn.usr))
