"""Append-only analysis snapshots. Current views never overwrite prior observations."""

from contextlib import closing, contextmanager
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import uuid

from .budgets import BUDGET


def digest(*parts):
    return sha256(
        json.dumps(parts, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


@contextmanager
def connect():
    folder = Path(
        os.environ.get("EXSOFTWARE_REVIEW_DIR")
        or (Path.home() / ".exsoftware" / "reviews")
    )
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    with closing(sqlite3.connect(folder / "review-v1.sqlite3", timeout=5)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.executescript("""
        CREATE TABLE IF NOT EXISTS analyses(id TEXT PRIMARY KEY, sha TEXT, config TEXT, body TEXT, checksum TEXT);
        CREATE INDEX IF NOT EXISTS by_binary ON analyses(sha,config);
        CREATE TABLE IF NOT EXISTS symbols(run TEXT REFERENCES analyses, id TEXT, name TEXT, address TEXT,
                                          PRIMARY KEY(run,id));
        CREATE TABLE IF NOT EXISTS instructions(run TEXT, symbol TEXT, id TEXT, address TEXT, file_offset INTEGER,
             PRIMARY KEY(run,symbol,id), FOREIGN KEY(run,symbol) REFERENCES symbols);
        CREATE TABLE IF NOT EXISTS edges(run TEXT, symbol TEXT, at TEXT, kind TEXT, target TEXT,
             FOREIGN KEY(run,symbol) REFERENCES symbols);
        CREATE TABLE IF NOT EXISTS decoded(run TEXT REFERENCES analyses, address TEXT,
            nbytes INTEGER NOT NULL, body TEXT NOT NULL, checksum TEXT NOT NULL, PRIMARY KEY(run,address));
        CREATE TABLE IF NOT EXISTS documents(id TEXT PRIMARY KEY, sha TEXT, body TEXT);
        CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, created TEXT, name TEXT, run TEXT REFERENCES analyses,
                                           docs TEXT, cached INTEGER);
        """)
        with db:
            yield db


def load_body(row):
    if not row or sha256(row["body"].encode()).hexdigest() != row["checksum"]:
        raise ValueError("Missing or damaged saved analysis")
    report = json.loads(row["body"])
    if (
        report.get("id") != row["id"]
        or report.get("sha256") != row["sha"]
        or report.get("config") != json.loads(row["config"])
    ):
        raise ValueError("Saved review identity mismatch")
    if "cache_schema" in report["config"]:
        if digest(row["sha"], report["config"]) != row["id"]:
            raise ValueError("Saved review cache key mismatch")
    return report


def cached(key):
    with connect() as db:
        row = db.execute("SELECT * FROM analyses WHERE id=?", (key,)).fetchone()
        return load_body(row) if row else None


def save(report, name, hit, documents=()):
    run = report["id"]
    now = datetime.now(timezone.utc).isoformat()
    session = uuid.uuid4().hex
    with connect() as db:
        if not hit:
            body = json.dumps(report, separators=(",", ":"))
            inserted = db.execute(
                "INSERT OR IGNORE INTO analyses VALUES(?,?,?,?,?)",
                (
                    run,
                    report["sha256"],
                    json.dumps(report["config"]),
                    body,
                    sha256(body.encode()).hexdigest(),
                ),
            )
            if inserted.rowcount:
                for fn in report["functions"]:
                    db.execute(
                        "INSERT INTO symbols VALUES(?,?,?,?)",
                        (run, fn["id"], fn["name"], fn["start"]),
                    )
                    db.executemany(
                        "INSERT INTO instructions VALUES(?,?,?,?,?)",
                        [
                            (run, fn["id"], i["id"], i["va"], i["offset"])
                            for i in fn["instructions"]
                        ],
                    )
                    db.executemany(
                        "INSERT INTO edges VALUES(?,?,?,?,?)",
                        [
                            (run, fn["id"], i["va"], i["kind"], i["target"])
                            for i in fn["instructions"]
                            if i["target"]
                        ],
                    )
        ids = []
        for doc in documents:
            key = digest(doc)
            db.execute(
                "INSERT OR IGNORE INTO documents VALUES(?,?,?)",
                (key, report["sha256"], json.dumps(doc)),
            )
            ids.append(key)
        db.execute(
            "INSERT INTO sessions VALUES(?,?,?,?,?,?)",
            (session, now, name, run, json.dumps(ids), int(hit)),
        )
    return session


def recent():
    with connect() as db:
        return [
            dict(r)
            for r in db.execute(
                "SELECT id,created,name FROM sessions ORDER BY created DESC LIMIT 100"
            )
        ]


def reopen(session):
    with connect() as db:
        row = db.execute("SELECT * FROM sessions WHERE id=?", (session,)).fetchone()
        if not row:
            raise ValueError("Unknown session")
        result = load_body(
            db.execute("SELECT * FROM analyses WHERE id=?", (row["run"],)).fetchone()
        )
        docs = []
        for key in json.loads(row["docs"]):
            obj = db.execute(
                "SELECT body FROM documents WHERE id=? AND sha=?",
                (key, result["sha256"]),
            ).fetchone()
            if not obj or digest(json.loads(obj[0])) != key:
                raise ValueError("Missing or damaged saved document")
            docs.append(json.loads(obj[0]))
        return dict(
            result,
            name=row["name"],
            session=session,
            documents=docs,
            cached=bool(row["cached"]),
        )


def detail(run, address):
    """Look up a checked observation. Only called for an opted-in saved run."""
    with connect() as db:
        row = db.execute(
            "SELECT body,checksum FROM decoded WHERE run=? AND address=?",
            (run, address),
        ).fetchone()
    if row is None:
        return None
    body = row["body"]
    if len(body) > BUDGET.detail_bytes or digest(run, address, body) != row["checksum"]:
        raise ValueError("Damaged saved function evidence")
    return json.loads(body)


def save_detail(run, fn):
    """Append once per run and VA. Never evict evidence to make room."""
    address = fn["start"]
    body = json.dumps(fn, separators=(",", ":"))
    if len(body) > BUDGET.detail_bytes:
        return False
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        count, used = db.execute(
            "SELECT count(*),coalesce(sum(nbytes),0) FROM decoded WHERE run=?",
            (run,),
        ).fetchone()
        if (
            count >= BUDGET.saved_details
            or len(body) + used > BUDGET.saved_detail_bytes
        ):
            return False
        inserted = db.execute(
            "INSERT OR IGNORE INTO decoded VALUES(?,?,?,?,?)",
            (run, address, len(body), body, digest(run, address, body)),
        )
        if inserted.rowcount:
            return True
    # Another app instance may have won this insert. Ignore timing differences.
    prior = detail(run, address)
    if (
        not prior
        or prior["id"] != fn["id"]
        or prior["instructions"] != fn["instructions"]
    ):
        raise ValueError("Conflicting saved function evidence")
    return True


def mark_saved(run, page):
    """Identify available detail without loading up to 64 instruction listings."""
    keys = [f["start"] for f in page["functions"]]
    if not keys:
        return
    with connect() as db:
        found = {
            r[0]
            for r in db.execute(
                "SELECT address FROM decoded WHERE run=? AND address IN ("
                + ",".join("?" for _ in keys)
                + ")",
                [run, *keys],
            )
        }
    page["functions"] = [
        dict(f, saved_detail=True) if f["start"] in found else f
        for f in page["functions"]
    ]
