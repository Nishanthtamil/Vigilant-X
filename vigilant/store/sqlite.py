"""
vigilant/store/sqlite.py
────────────────────────
SQLite evidence store keyed by content hash.

Functions are keyed by (USR, function hash) and obligations by their stable
ID, so a second run over unchanged code inserts nothing new. Runs record what
was analysed and with which tool versions. The `verdicts` table is keyed by
obligation, engine, engine version and engine config: a verdict is reused
only when all four match (CLAUDE.md rule 6).
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from vigilant.frontend.facts import Function, ProjectFacts
from vigilant.obligations.model import Obligation

SCHEMA_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS runs (
    id            INTEGER PRIMARY KEY,
    started_at    TEXT NOT NULL,
    root          TEXT NOT NULL,
    revision      TEXT NOT NULL,
    tool_versions TEXT NOT NULL,          -- JSON object
    obligation_set_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS units (
    run_id     INTEGER NOT NULL REFERENCES runs(id),
    file       TEXT NOT NULL,
    flags_hash TEXT NOT NULL,
    status     TEXT NOT NULL,
    errors     TEXT NOT NULL,             -- JSON array
    PRIMARY KEY (run_id, file, flags_hash)
);

CREATE TABLE IF NOT EXISTS functions (
    usr           TEXT NOT NULL,
    function_hash TEXT NOT NULL,
    name          TEXT NOT NULL,
    file          TEXT NOT NULL,
    line          INTEGER NOT NULL,
    facts         TEXT NOT NULL,          -- JSON of the Function record
    PRIMARY KEY (usr, function_hash)
);

CREATE TABLE IF NOT EXISTS obligations (
    id            TEXT PRIMARY KEY,
    function_usr  TEXT NOT NULL,
    function_hash TEXT NOT NULL,
    kind          TEXT NOT NULL,
    detail        TEXT NOT NULL,
    file          TEXT NOT NULL,
    line          INTEGER NOT NULL,
    col           INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS run_obligations (
    run_id        INTEGER NOT NULL REFERENCES runs(id),
    obligation_id TEXT NOT NULL REFERENCES obligations(id),
    PRIMARY KEY (run_id, obligation_id)
);

CREATE TABLE IF NOT EXISTS verdicts (
    obligation_id  TEXT NOT NULL REFERENCES obligations(id),
    engine         TEXT NOT NULL,
    engine_version TEXT NOT NULL,
    config_hash    TEXT NOT NULL,
    verdict        TEXT NOT NULL,
    evidence       TEXT NOT NULL,         -- JSON
    assumptions    TEXT NOT NULL,         -- JSON
    created_at     TEXT NOT NULL,
    PRIMARY KEY (obligation_id, engine, engine_version, config_hash)
);
"""


class StoreError(Exception):
    pass


class Store:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self.db = sqlite3.connect(path)
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.executescript(_SCHEMA)
        row = self.db.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
        if row is None:
            self.db.execute("INSERT INTO meta VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
            self.db.commit()
        elif int(row[0]) != SCHEMA_VERSION:
            raise StoreError(f"{path} has schema {row[0]}, this build expects {SCHEMA_VERSION}")

    def close(self) -> None:
        self.db.close()

    def __enter__(self) -> Store:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def record_run(self, facts: ProjectFacts, obligations: Iterable[Obligation], revision: str,
                   tool_versions: dict[str, str], set_hash: str) -> int:
        obls = list(obligations)
        with self.db:
            cur = self.db.execute(
                "INSERT INTO runs (started_at, root, revision, tool_versions, obligation_set_hash)"
                " VALUES (?, ?, ?, ?, ?)",
                (datetime.now(UTC).isoformat(timespec="seconds"), str(facts.root), revision,
                 json.dumps(tool_versions, sort_keys=True), set_hash),
            )
            run_id = int(cur.lastrowid or 0)
            self.db.executemany(
                "INSERT OR REPLACE INTO units VALUES (?, ?, ?, ?, ?)",
                [(run_id, u.file, u.flags_hash, u.status.value, json.dumps(u.errors))
                 for u in facts.units],
            )
            self.db.executemany(
                "INSERT OR IGNORE INTO functions VALUES (?, ?, ?, ?, ?, ?)",
                [(f.usr, f.function_hash, f.name, f.file, f.line, _function_json(f))
                 for f in facts.functions],
            )
            self.db.executemany(
                "INSERT OR IGNORE INTO obligations VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [(o.id, o.function_usr, o.function_hash, o.kind.value, o.detail,
                  o.location.file, o.location.line, o.location.column) for o in obls],
            )
            self.db.executemany(
                "INSERT INTO run_obligations VALUES (?, ?)", [(run_id, o.id) for o in obls],
            )
        return run_id

    def run_obligation_ids(self, run_id: int) -> set[str]:
        rows = self.db.execute(
            "SELECT obligation_id FROM run_obligations WHERE run_id = ?", (run_id,))
        return {r[0] for r in rows}

    def counts(self) -> dict[str, int]:
        return {t: int(self.db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0])
                for t in ("runs", "functions", "obligations", "verdicts")}


def _function_json(f: Function) -> str:
    return json.dumps(asdict(f), sort_keys=True)
