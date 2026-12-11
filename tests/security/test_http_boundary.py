from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from exsoftware import api
from exsoftware.isolate.wire import decode


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(api, "analyze_bytes", lambda data, **kw: SimpleNamespace(
        to_dict=lambda: {"size": len(data), "name": kw["name"]}))
    with TestClient(api.app, base_url="http://127.0.0.1", client=("127.0.0.1", 5000),
                    headers={"Authorization": "Bearer " + api.TOKEN}) as session:
        yield session


def test_access(client):
    assert client.get("/api/health").status_code == 200
    assert client.get("/api/progress").json() == {"stage": None}
    assert client.get("/api/progress", headers={"Authorization": ""}).status_code == 401
    for key, value in [("Host", "evil.test"), ("Origin", "null"), ("Origin", "http://127.0.0.1:9"),
                       ("Sec-Fetch-Site", "cross-site")]:
        assert client.post("/api/analyze", headers={key: value}).status_code == 403
    assert client.post("/api/analyze", headers={"Authorization": ""}).status_code == 401
    assert client.post("/api/analyze-path", json={"path": "private"}).status_code == 410
    with pytest.raises(ValueError):
        api.run_server(host="0.0.0.0", open_browser=False)


def test_upload(client):
    url = "/api/analyze?max_bytes=4"
    assert client.post(url, files={"file": ("../ok", b"1234")}).json() == {"size": 4, "name": "ok"}
    assert client.post(url, files={"file": ("big", b"12345")}).status_code == 413
    assert client.post(url, files={"wrong": ("x", b"x")}).status_code == 400
    headers = {"Content-Type": "multipart/form-data; boundary=x"}
    start = b'--x\r\nContent-Disposition: form-data; name="file"; filename="x"\r\n\r\n'
    assert client.post(url, headers=headers, content=iter([start, b"a" * 70000])).status_code == 413
    assert client.post(url, headers=headers, content=start + b"x").status_code == 400


@pytest.mark.parametrize("raw", [b'{"a":1,"a":2}', b'NaN', b'1e999', b'['*50+b']'*50, b'"\\ud800"'])
def test_invalid_worker_json(raw):
    with pytest.raises(ValueError):
        decode(raw)
