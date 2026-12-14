"""Single-user loopback HTTP adapter. Keep filesystem selection in the CLI."""
from __future__ import annotations

from contextlib import contextmanager
import hmac
import os
import re
import secrets
import webbrowser
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool
from starlette.formparsers import MultiPartException, MultiPartParser

from . import __version__
from .context import DEFAULT_MAX_BYTES
from .isolate.control import Cancelled, Control, current
from .pipeline import ComparisonAnalysis, analyze_bytes

STATIC_DIR = Path(__file__).resolve().parent / "ui" / "static"
TOKEN = os.environ.get("EXSOFTWARE_TOKEN") or secrets.token_urlsafe(32)
app = FastAPI(title="ExSoftware", version=__version__, docs_url=None, redoc_url=None)
busy = False
upload_stage = None
active_review = None


@contextmanager
def review_job(job):
    global active_review
    if busy or active_review is not None:
        raise HTTPException(429, "Another inspection is running.")
    active_review = Control(job)
    reset = current.set(active_review)
    try:
        yield
    except Cancelled as exc:
        raise HTTPException(409, str(exc)) from exc
    finally:
        current.reset(reset)
        active_review = None


@app.middleware("http")
async def local_only(request: Request, call_next):
    headers = request.headers
    host = headers.get("host", "")
    if (not request.client or request.client.host not in ("127.0.0.1", "::1")
            or len(headers.getlist("host")) != 1
            or not re.fullmatch(r"(127\.0\.0\.1|localhost|\[::1\])(:[0-9]{1,5})?", host)
            or headers.getlist("origin") not in ([], ["http://" + host])
            or headers.get("sec-fetch-site") not in (None, "none", "same-origin")):
        return JSONResponse({"detail": "Loopback and same origin required."}, 403)
    if request.scope["path"] not in ("/", "/api/health") and not request.scope["path"].startswith("/static/"):
        if not hmac.compare_digest(headers.get("authorization", "").encode(), ("Bearer " + TOKEN).encode()):
            return JSONResponse({"detail": "Open the private launch link again."}, 401)
    response = await call_next(request)
    response.headers.update({
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
    })
    return response


@app.get("/api/health")
def health():
    return dict(ok=True, static_only=True, executes_files=False, schema_version=1,
                engine_version=__version__, sandbox=False, containment="static-parser")


@app.get("/api/security-status")
def security_status():
    from .isolate.status import inspect_isolation
    return inspect_isolation()


@app.get("/api/progress")
async def analysis_progress():
    return {"stage": upload_stage}


class TooLarge(MultiPartException):
    pass


class UploadParser(MultiPartParser):
    """Limit headers and individual file bytes before Starlette spools them."""

    def on_part_begin(self):
        super().on_part_begin()
        self.header_bytes = self.file_bytes = 0

    def on_header_field(self, data, start, end):
        self.check_header(end - start)
        super().on_header_field(data, start, end)

    def on_header_value(self, data, start, end):
        self.check_header(end - start)
        super().on_header_value(data, start, end)

    def check_header(self, size):
        self.header_bytes += size
        if self.header_bytes > 8192:
            raise TooLarge("Multipart headers exceed 8 KiB.")

    def on_part_data(self, data, start, end):
        self.file_bytes += end - start
        if self.file_bytes > self.limit:
            raise TooLarge("File exceeds analysis limit.")
        super().on_part_data(data, start, end)

    finished = False

    def on_end(self):
        self.finished = True


async def inspect_uploads(request, names, limit, combine, *, review=None):
    global busy, upload_stage
    if busy:
        raise HTTPException(429, "Another inspection is running.")
    if not request.headers.get("content-type", "").lower().startswith("multipart/form-data;"):
        raise HTTPException(415, "Expected multipart/form-data.")
    budget = len(names) * limit + 65536
    length = request.headers.get("content-length", "0")
    if not length.isdecimal() or len(length) > 18 or int(length) > budget:
        raise HTTPException(413, "Request exceeds upload limit.")

    async def bounded():
        remaining = budget
        async for chunk in request.stream():
            remaining -= len(chunk)
            if remaining < 0:
                raise TooLarge("Request exceeds upload limit.")
            if current.get():
                current.get().checkpoint(f"Reading upload · {(budget-remaining)/2**20:.1f} MiB")
            yield chunk

    if len(request.headers["content-type"]) > 1024:
        raise HTTPException(400, "Content-Type too long.")
    parser = UploadParser(request.headers, bounded(), max_files=len(names), max_fields=0)
    parser.limit = limit
    busy = True
    upload_stage = "Reading files"
    try:
        try:
            form = await parser.parse()
        except Cancelled:
            raise
        except TooLarge as exc:
            raise HTTPException(413, exc.message) from exc
        except (MultiPartException, ValueError, KeyError, LookupError, AssertionError) as exc:
            raise HTTPException(400, "Malformed multipart upload.") from exc
        if not parser.finished or set(form) != set(names):
            raise HTTPException(400, "Expected complete file fields " + ", ".join(names))
        reports = []
        comparison = ComparisonAnalysis() if len(names) == 2 else None

        def inspect(data, name, side):
            def publish(stage):
                global upload_stage
                upload_stage = f"{side.capitalize()} · {stage}" if comparison else stage

            if review is not None:
                publish("Validating evidence" if review[0] == "document" else "Discovering functions and decoding")
                try:
                    return review[1](data, name)
                except Cancelled:
                    raise
                except ValueError as exc:
                    raise HTTPException(422, str(exc)[:300]) from exc
            report = analyze_bytes(data, name=name, max_bytes=limit, comparison=comparison, progress=publish)
            if comparison:
                from .compare import comparison_input
                return comparison_input(report)
            return report.to_dict()

        for key in names:
            file = form[key]
            name = (file.filename or "upload").replace(chr(92), "/").split("/")[-1]
            data = await file.read(limit + 1)
            if len(data) > limit:
                raise HTTPException(413, "File exceeds analysis limit.")
            reports.append(await run_in_threadpool(inspect, data, name, key))
            del data
        upload_stage = "Comparing recorded evidence" if comparison else "Preparing the report"
        return await run_in_threadpool(lambda: JSONResponse(combine(*reports)))
    finally:
        upload_stage = None
        busy = False
        # Also close partial spools on disconnect, cancellation and decoder errors.
        for spool in parser._files_to_close_on_error:
            spool.close()


@app.post("/api/analyze")
async def analyze_upload(request: Request, max_bytes: int = Query(DEFAULT_MAX_BYTES, ge=1, le=DEFAULT_MAX_BYTES)):
    return await inspect_uploads(request, ["file"], max_bytes, lambda report: report)


@app.post("/api/compare")
async def compare_uploads(request: Request, max_bytes: int = Query(DEFAULT_MAX_BYTES, ge=1, le=DEFAULT_MAX_BYTES)):
    from .compare import compare
    return await inspect_uploads(request, ["before", "after"], max_bytes, compare)


@app.post("/api/analyze-path")
def analyze_local_path():
    raise HTTPException(410, "Server paths are disabled. Upload a file or use exsoftware analyze locally.")


@app.post("/api/workstation/analyze")
async def review_binary(request: Request, save: bool = False,
                        job: str | None = Query(None, pattern="^[a-f0-9]{32}$")):
    from .workstation.service import analyze, MAX_INPUT
    with review_job(job):
        return await inspect_uploads(request, ["file"], MAX_INPUT, lambda r: r,
                                 review=("binary", lambda data, name: analyze(data, name, save)))


@app.post("/api/workstation/comparison")
async def comparison_evidence(request: Request,
                              job: str | None = Query(None, pattern="^[a-f0-9]{32}$")):
    from .workstation.comparison import review
    from .workstation.service import MAX_DOCUMENT
    with review_job(job):
        return await inspect_uploads(request, ["file"], MAX_DOCUMENT, lambda r: r,
                                     review=("document", lambda data, name: review(data)))


@app.post("/api/workstation/document")
async def attach_document(request: Request, sha: str = Query(pattern="^[a-f0-9]{64}$"),
                          session: str | None = Query(None, pattern="^[a-f0-9]{32}$")):
    from .workstation.service import document, MAX_DOCUMENT
    return await inspect_uploads(request, ["file"], MAX_DOCUMENT, lambda r: r,
                                 review=("document", lambda data, name: document(data, sha, session)))


@app.get("/api/workstation/sessions")
def saved_reviews():
    from .workstation.store import recent
    return recent()


@app.get("/api/workstation/sessions/{session}")
def saved_review(session: str):
    from .workstation.service import reopen
    try:
        return reopen(session)
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc


@app.get("/api/workstation/page/{view}")
def review_page(view: str, offset: int = Query(0, ge=0), q: str = Query("", max_length=128)):
    from .workstation.service import page
    try:
        return page(view, offset, q)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.post("/api/workstation/decode/{view}")
async def review_function(view: str, job: str | None = Query(None, pattern="^[a-f0-9]{32}$"),
                          va: str = Query(pattern="^0x[0-9a-f]{1,16}$")):
    global busy, upload_stage
    from .workstation.service import detail
    with review_job(job):
        busy, upload_stage = True, "Decoding selected function"
        try:
            return await run_in_threadpool(detail, view, va)
        except Cancelled:
            raise
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        finally:
            busy, upload_stage = False, None


@app.post("/api/workstation/cancel/{job}")
async def cancel_review(job: str):
    control = active_review
    if control is None or control.token != job:
        raise HTTPException(404, "No matching review in progress.")
    if not control.cancel():
        raise HTTPException(409, "Review already finalizing.")
    return {"requested": True}


@app.get("/api/workstation/resources")
def resources():
    control = active_review
    stage = upload_stage
    if control:
        stage = "Cancelling and cleaning up" if control.stop.is_set() else control.stage
    try:
        import psutil
        parent = psutil.Process()
        children = parent.children(recursive=True)
        rss = parent.memory_info().rss
        for child in children:
            try:
                rss += child.memory_info().rss
            except psutil.Error:
                pass
        return dict(stage=stage, rss_mib=round(rss/2**20,1), children=len(children))
    except ImportError:
        return dict(stage=stage)


@app.post("/api/workstation/explain")
async def explain_review(session: str, symbol: str, other: str = "", gpu: bool = False):
    global busy, upload_stage
    from .workstation.explain import explain
    if busy:
        raise HTTPException(429, "Another inspection is running.")
    busy, upload_stage = True, "Generating an optional local interpretation"
    try:
        return await run_in_threadpool(explain, session, symbol, other, gpu)
    except (ValueError, OSError) as exc:
        raise HTTPException(422, "Local explanation unavailable. Verify the saved selection and local qwen3.5:4b model.") from exc
    finally:
        busy, upload_stage = False, None


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/")
def index():
    return FileResponse(STATIC_DIR / "index.html")


def run_server(*, host="127.0.0.1", port=8745, open_browser=True):
    import uvicorn

    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("Only loopback hosts are supported.")
    host = "127.0.0.1" if host == "localhost" else host
    config = uvicorn.Config(app, host=host, port=port, proxy_headers=False, access_log=False,
                            limit_concurrency=16, ws="none")
    # Bind before disclosing the fragment to a browser on this port.
    with config.bind_socket() as sock:
        authority = "[::1]" if host == "::1" else host
        url = f"http://{authority}:{sock.getsockname()[1]}/#{TOKEN}"
        print("Private launch link (keep secret)", url, flush=True)
        if open_browser:
            webbrowser.open(url)
        uvicorn.Server(config).run(sockets=[sock])
