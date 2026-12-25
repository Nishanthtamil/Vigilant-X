"""
vigilant/store/sqlite.py
────────────────────────
SQLite evidence store keyed by content hash.

Functions are keyed by (USR, function hash) and obligations by their stable
ID, so a second run over unchanged code inserts nothing new. Runs record what
was analysed and with which tool versions. The `verdicts` table is keyed by
obligation, engine, engine version, engine config and context (a hash of the
function's call cone: callees, external calls, globals, entry status). An
obligation ID only covers its own function, but a verdict also depends on
what the function calls, so a verdict is reused only when all five match
(CLAUDE.md rule 6).
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterable
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from vigilant.frontend.facts import Function, ProjectFacts
from vigilant.obligations.model import Obligation

SCHEMA_VERSION = 3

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

CREATE TABLE IF NOT EXISTS run_functions (
    run_id      INTEGER NOT NULL REFERENCES runs(id),
    usr         TEXT NOT NULL,
    fingerprint TEXT NOT NULL,            -- contracts/dirty.py
    PRIMARY KEY (run_id, usr)
);

CREATE TABLE IF NOT EXISTS verdicts (
    obligation_id  TEXT NOT NULL REFERENCES obligations(id),
    engine         TEXT NOT NULL,
    engine_version TEXT NOT NULL,
    config_hash    TEXT NOT NULL,
    context_hash   TEXT NOT NULL,         -- the call cone the verdict was computed in
    verdict        TEXT NOT NULL,
    evidence       TEXT NOT NULL,         -- JSON
    assumptions    TEXT NOT NULL,         -- JSON
    created_at     TEXT NOT NULL,
    PRIMARY KEY (obligation_id, engine, engine_version, config_hash, context_hash)
);
"""


class StoreError(Exception):
    pass


class Store:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        # Engines run in worker threads; every access below takes the lock.
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.lock = threading.Lock()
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
                   tool_versions: dict[str, str], set_hash: str,
                   fingerprints: dict[str, str] | None = None) -> int:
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
            self.db.executemany(
                "INSERT INTO run_functions VALUES (?, ?, ?)",
                [(run_id, u, h) for u, h in sorted((fingerprints or {}).items())],
            )
        return run_id

    def run_obligation_ids(self, run_id: int) -> set[str]:
        rows = self.db.execute(
            "SELECT obligation_id FROM run_obligations WHERE run_id = ?", (run_id,))
        return {r[0] for r in rows}

    def base_fingerprints(self, revision: str) -> dict[str, str] | None:
        """Fingerprints of the latest run recorded for `revision`, None if there is none."""
        row = self.db.execute(
            "SELECT MAX(run_id) FROM run_functions JOIN runs ON runs.id = run_id"
            " WHERE revision = ?", (revision,)).fetchone()
        if row[0] is None:
            return None
        return dict(self.db.execute(
            "SELECT usr, fingerprint FROM run_functions WHERE run_id = ?", (row[0],)))

    def cached_verdicts(self, obligation_ids: Iterable[str], engine: str, engine_version: str,
                        config_hash: str, context_hash: str) -> dict[str, tuple[str, str, str]]:
        """obligation ID -> (verdict, evidence JSON, assumptions JSON)."""
        ids = list(obligation_ids)
        out: dict[str, tuple[str, str, str]] = {}
        with self.lock:
            out.update(self._cached(ids, engine, engine_version, config_hash, context_hash))
        return out

    def _cached(self, ids: list[str], engine: str, engine_version: str, config_hash: str,
                context_hash: str) -> dict[str, tuple[str, str, str]]:
        out: dict[str, tuple[str, str, str]] = {}
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            rows = self.db.execute(
                "SELECT obligation_id, verdict, evidence, assumptions FROM verdicts"
                " WHERE engine = ? AND engine_version = ? AND config_hash = ?"
                " AND context_hash = ? AND obligation_id IN"
                f" ({','.join('?' * len(chunk))})",
                (engine, engine_version, config_hash, context_hash, *chunk))
            for oid, v, ev, asm in rows:
                out[oid] = (v, ev, asm)
        return out

    def put_verdicts(self, rows: Iterable[tuple[str, str, str, str, str, str, str, str]]) -> None:
        """(obligation ID, engine, version, config hash, context hash, verdict,
        evidence JSON, assumptions JSON)."""
        now = datetime.now(UTC).isoformat(timespec="seconds")
        with self.lock, self.db:
            self.db.executemany(
                "INSERT OR REPLACE INTO verdicts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [(*r, now) for r in rows])

    def counts(self) -> dict[str, int]:
        return {t: int(self.db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0])
                for t in ("runs", "functions", "obligations", "verdicts")}


def _function_json(f: Function) -> str:
    return json.dumps(asdict(f), sort_keys=True)
