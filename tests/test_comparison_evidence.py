"""Only constructed result files. No provider, binary or disassembler required."""

from contextlib import closing
import sqlite3
import pytest

from exsoftware.workstation import comparison, comparison_reader, service
from exsoftware.isolate.control import Cancelled, Control, current


def sample(provider="BinDiff", count=2, extra=""):
    with closing(sqlite3.connect(":memory:")) as db:
        if not hasattr(db, "serialize"):
            pytest.skip("SQLite serialization unavailable")
        if provider == "BinDiff":
            db.executescript("""
             CREATE TABLE file(id,filename);
             CREATE TABLE metadata(version);
             CREATE TABLE function(id INTEGER PRIMARY KEY,address1,name1,address2,name2,similarity,confidence);
             INSERT INTO file VALUES(1,'PRIVATE_PATH');
            """)
            db.executemany(
                "INSERT INTO function VALUES(?,?,?,?,?,?,?)",
                [
                    (
                        i,
                        0x140001000 + i * 64,
                        f"mesh_{i}",
                        0x140010000 + i * 64,
                        f"mesh_v2_{i}",
                        0.74,
                        0.91,
                    )
                    for i in range(count)
                ],
            )
        else:
            db.executescript("""
             CREATE TABLE config(main_db,diff_db,version,date);
             INSERT INTO config VALUES('PRIVATE_PATH','do not open','example','');
             CREATE TABLE results(type,line,address,name,address2,name2,ratio,nodes1,nodes2,description);
             CREATE TABLE unmatched(type,line,address,name);
             INSERT INTO results VALUES('best',1,'140001000','mesh','140002000','mesh_new','1.000','9','9','Fixture');
             INSERT INTO results VALUES('partial',2,'140001080','<b>camera</b>','140002080','camera','0.72',12,15,'Example only');
             INSERT INTO results VALUES('multimatch',3,'140001100','shape','140002100','cube',.60,10,9,'Fixture');
             INSERT INTO results VALUES('unreliable',4,'140001200','scene','140002200','scene_v2',.4,6,5,'Fixture');
             INSERT INTO unmatched VALUES('primary',5,'140001350','frame');
             INSERT INTO unmatched VALUES('secondary',6,'140002350','layer');
            """)
        db.executescript(extra)
        return db.serialize()


def read(*args, **kwargs):
    return comparison.validate(comparison_reader._read(sample(*args, **kwargs)))


def test_bindiff():
    r = read()
    assert r["provider"] == "BinDiff" and not r["truncated"]
    assert r["rows"][0] == [
        "pair",
        ["0x140001000", "mesh_0", None],
        ["0x140010000", "mesh_v2_0", None],
        0.74,
        0.91,
        "",
        False,
    ]
    assert "PRIVATE_PATH" not in str(r)


def test_diaphora():
    r = read("Diaphora")
    assert r["provider"] == "Diaphora"
    assert "PRIVATE_PATH" not in str(r)
    best, partial, multi, low, primary, secondary = r["rows"]
    assert best[1] == ["0x140001000", "mesh", 9] and best[3:5] == [1.0, None]
    assert partial[2][2] == 15 and multi[-1] and low[0] == "unreliable"
    assert primary[2] is None and secondary[1] is None


def test_ambiguity_across_pages():
    r = read(count=130, extra="UPDATE function SET address1=5368713216 WHERE id=129")
    assert r["rows"][0][-1] and r["rows"][-1][-1] and not r["rows"][1][-1]


def test_limits(monkeypatch):
    monkeypatch.setattr(comparison_reader, "MAX_ROWS", 2)
    assert not read(count=2)["truncated"]
    r = read(count=3)
    assert r["truncated"] and len(r["rows"]) == 2
    monkeypatch.setattr(comparison_reader, "MAX_ENCODED", 32)
    assert read()["truncated"]


@pytest.mark.parametrize(
    "extra",
    [
        "CREATE VIEW v AS SELECT * FROM function",
        "CREATE TRIGGER t AFTER INSERT ON file BEGIN DELETE FROM function; END",
        "UPDATE function SET address1=-42",
        "UPDATE function SET similarity=1.1",
        "UPDATE function SET confidence='NaN'",
        "UPDATE function SET name1=x'01'",
        "CREATE TABLE config(x); CREATE TABLE results(x); CREATE TABLE unmatched(x)",
    ],
)
def test_unsupported(extra):
    with pytest.raises(ValueError):
        read(extra=extra)


def test_no_saved_sql_or_attachments():
    with closing(sqlite3.connect(":memory:")) as db:
        db.set_authorizer(comparison_reader._authorize)
        for sql in (
            "ATTACH DATABASE ':memory:' AS foo",
            "SELECT random()",
            "CREATE TABLE x(id)",
            "PRAGMA user_version",
        ):
            with pytest.raises(sqlite3.Error):
                db.execute(sql)


def test_parent_checks_and_cancellation(monkeypatch):
    source = comparison_reader._read(sample())
    monkeypatch.setattr(service, "run", lambda *args: (source, {}))
    with pytest.raises(ValueError):
        comparison.review(b"X" * (service.MAX_DOCUMENT + 1))
    source["rows"][0][1][0] = "not an address"
    with pytest.raises(ValueError):
        comparison.review(b"x")
    control = Control("one")
    token = current.set(control)
    try:
        control.cancel()
        with pytest.raises(Cancelled):
            comparison.review(b"x")
    finally:
        current.reset(token)


@pytest.mark.parametrize("data", [b"", b"MZ", b"SQLite format 3\x00" + bytes(200)])
def test_bad_headers(data):
    with pytest.raises(ValueError):
        comparison_reader._read(data)


def test_strip_control_characters():
    assert (
        read(extra="UPDATE function SET name1='A'||char(8238)||'B'")["rows"][0][1][1]
        == "A B"
    )


def test_legacy_without_labels():
    r = read(
        extra="ALTER TABLE function RENAME COLUMN name1 TO unused1; ALTER TABLE function RENAME COLUMN name2 TO unused2"
    )
    assert r["rows"][0][1][1] == r["rows"][0][2][1] == ""
