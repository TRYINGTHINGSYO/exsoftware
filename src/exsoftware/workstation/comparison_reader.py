"""Read a single SQLite snapshot in the contained worker only."""

from contextlib import closing
import json
import re
import sqlite3

from ..analyzers.base import Analyzer
from .comparison import SPEC, KINDS, MAX_ROWS, MAX_ENCODED, _number, _label, _side
from .documents import require


def _bindiff(db):
    # Older upstream snapshots predate the two optional name columns.
    columns = {
        c[0] for c in db.execute('SELECT * FROM main."function" LIMIT 0').description
    }
    if {"name1", "name2"} <= columns:
        query = 'SELECT address1,name1,address2,name2,similarity,confidence FROM main."function" NOT INDEXED'
    else:
        require(not ({"name1", "name2"} & columns))
        query = 'SELECT address1,NULL,address2,NULL,similarity,confidence FROM main."function" NOT INDEXED'
    for a, n, b, m, similarity, confidence in db.execute(query):
        yield [
            "pair",
            _side(a, n),
            _side(b, m),
            _number(similarity),
            _number(confidence),
            "",
        ]


def _diaphora(db):
    for kind, a, n, b, m, ratio, x, y, description in db.execute(
        "SELECT type,address,name,address2,name2,ratio,nodes1,nodes2,description FROM main.results NOT INDEXED"
    ):
        require(kind in KINDS[:4])
        yield [
            kind,
            _side(a, n, x),
            _side(b, m, y),
            _number(ratio),
            None,
            _label(description),
        ]
    for kind, va, name in db.execute(
        "SELECT type,address,name FROM main.unmatched NOT INDEXED"
    ):
        require(kind in KINDS[4:])
        side = _side(va, name)
        yield [
            kind,
            side if kind == "primary" else None,
            side if kind == "secondary" else None,
            None,
            None,
            "",
        ]


def _authorize(action, table, column, database, source):
    if action == sqlite3.SQLITE_SELECT and source is None:
        return sqlite3.SQLITE_OK
    if (
        action == sqlite3.SQLITE_READ
        and database == "main"
        and source is None
        and table
        in ("sqlite_master", "sqlite_schema", "function", "unmatched", "results")
    ):
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def _read(data):
    # Only called by the dedicated contained analyzer. No file paths, provider
    # settings, saved SQL, names of databases or external plugins are followed.
    require(data[:16] == b"SQLite format 3\x00" and data[18:20] == b"\x01\x01")
    with closing(sqlite3.connect(":memory:", cached_statements=0)) as db:
        require(hasattr(db, "deserialize"))
        db.deserialize(data)
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA temp_store=MEMORY")
        require(db.execute("PRAGMA trusted_schema").fetchone() == (0,))
        require(db.execute("PRAGMA query_only").fetchone() == (1,))
        db.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 65536)
        db.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, 16384)
        db.setlimit(sqlite3.SQLITE_LIMIT_COLUMN, 100)
        db.setlimit(sqlite3.SQLITE_LIMIT_EXPR_DEPTH, 32)
        db.set_authorizer(_authorize)
        ticks = iter(range(4000))
        db.set_progress_handler(lambda: int(next(ticks, None) is None), 1000)
        objects = db.execute(
            "SELECT type,name,sql FROM main.sqlite_schema LIMIT 129"
        ).fetchall()
        require(len(objects) <= 128)
        tables = set()
        for kind, name, sql in objects:
            require(kind in ("index", "table"))
            if kind == "table":
                require(
                    isinstance(sql, str) and re.match(r"CREATE\s+TABLE\s", sql, re.I)
                )
                tables.add(name)
        bd = {"function", "file", "metadata"} <= tables
        dia = {"results", "unmatched", "config"} <= tables
        require(bd != dia)
        rows = []
        budget = MAX_ENCODED
        for row in (_bindiff if bd else _diaphora)(db):
            budget -= len(json.dumps(row)) + 2
            if len(rows) >= MAX_ROWS or budget < 0:
                break
            rows.append(row)
        else:
            return dict(
                provider="BinDiff" if bd else "Diaphora", rows=rows, truncated=False
            )
        return dict(provider="BinDiff" if bd else "Diaphora", rows=rows, truncated=True)


class Comparison(Analyzer):
    name = SPEC.name
    version = "1.0.0"
    title = "Saved comparison"

    def analyze(self, ctx):
        try:
            report = _read(ctx.data)
        except (sqlite3.Error, ValueError, TypeError, OverflowError, AttributeError):
            raise ValueError(
                "Unsupported or invalid comparison database. Use a closed, standalone BinDiff or Diaphora results file."
            ) from None
        return self.result(details={"review": report})
