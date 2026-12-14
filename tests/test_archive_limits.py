import io
import tarfile
from types import SimpleNamespace
import zipfile

import pytest

from exsoftware.analyzers.archive import ArchiveAnalyzer


def analyze(data, kind='zip'):
    return ArchiveAnalyzer().analyze(SimpleNamespace(data=data, identity=SimpleNamespace(detected_type=kind)))


def test_duplicate_names_and_bounded_preview(monkeypatch):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as archive:
        archive.writestr('same', b'%PDF-1.7\n' + b'x' * 99991)
        with pytest.warns(UserWarning):
            archive.writestr('same', b'hello world')
    reads = []
    original = zipfile.ZipExtFile.read

    def record(self, n=-1):
        reads.append(n)
        return original(self, n)

    monkeypatch.setattr(zipfile.ZipExtFile, 'read', record)
    first, second = analyze(buf.getvalue()).details['peek']
    assert first['detected_type'] == 'pdf' and second['detected_type'] != 'pdf'
    assert first['partial'] and not second['partial']
    assert reads == [4096, 4096]


@pytest.mark.parametrize('size', [400, 401, 500])
def test_tar_boundary(size, monkeypatch):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w') as archive:
        for i in range(size):
            archive.addfile(tarfile.TarInfo(str(i)))
    monkeypatch.setattr(tarfile.TarFile, 'getmembers', lambda *_: pytest.fail('unbounded listing'))
    details = analyze(buf.getvalue(), 'tar').details
    assert len(details['members']) == 400
    assert details['listing_truncated'] == (size > 400)


def test_malformed_headers():
    assert analyze(b'PK\x03\x04').findings[0].id == 'archive.bad-zip'
    assert analyze(b'bad', 'tar').errors


def test_zip_reports_partial_listing():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as archive:
        for i in range(405):
            archive.writestr(str(i), b'')
    details = analyze(buf.getvalue()).details
    assert details['listing_truncated'] and details['total_entries'] == 405
    assert len(details['members']) == 400
