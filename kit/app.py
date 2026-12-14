"""Casebook — Local non-AI OSINT session workbench."""

from __future__ import annotations

import io
import json
import re
import shutil
import time
import uuid
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from PIL import ExifTags, Image, TiffImagePlugin
from pydantic import BaseModel, Field

from kit.triage.decoder import decode_text
from kit.triage.domain_triage import analyze_domain
from kit.triage.file_triage import (
    ZXING_AVAILABLE,
    _find_exiftool,
    _find_ffmpeg,
    _find_ffprobe,
    analyze_file,
)
from kit.triage.identity_triage import (
    analyze_github,
    check_gravatar,
    check_top_ctf_sites,
    job_manager,
)

BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parent
SESSIONS_DIR = BASE_DIR / "sessions"
STATIC_DIR = BASE_DIR / "static"
PLAYBOOK_PATH = ROOT_DIR / "notes" / "osint-playbook.md"
CYBERCHEF_PATH = STATIC_DIR / "cyberchef" / "CyberChef.html"

SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
STATIC_DIR.mkdir(parents=True, exist_ok=True)

SAFE_SID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")

app = FastAPI(title="Casebook", version="1.0.0")


def _validate_sid(sid: str) -> str:
    if not SAFE_SID_RE.match(sid):
        raise HTTPException(status_code=400, detail="Invalid session id")
    return sid


def _session_file(sid: str) -> Path:
    return SESSIONS_DIR / f"{_validate_sid(sid)}.json"


def _default_session(sid: str | None = None, title: str = "Flag #1") -> dict[str, Any]:
    now = int(time.time())
    return {
        "id": sid or f"flag-{uuid.uuid4().hex[:8]}",
        "title": title,
        "difficulty": "easy",
        "status": "open",
        "flag_pattern": r"CTF\{[^}\s]+\}",
        "flag_value": "",
        "elapsed_sec": 0,
        "created_at": now,
        "updated_at": now,
        "targets": {
            "username": "",
            "email": "",
            "domain": "",
            "keyword": "",
            "coords": "",
        },
        "leads": [],
        "notes": "",
        "results": {
            "file": None,
            "domain": None,
            "github": None,
            "identity": None,
            "decoder": None,
        },
    }


def _load_session(sid: str) -> dict[str, Any]:
    path = _session_file(sid)
    if not path.exists():
        raise HTTPException(status_code=404, detail="Session not found")
    return json.loads(path.read_text(encoding="utf-8"))


def _save_session(data: dict[str, Any]) -> dict[str, Any]:
    sid = _validate_sid(data["id"])
    data["updated_at"] = int(time.time())
    _session_file(sid).write_text(json.dumps(data, indent=2), encoding="utf-8")
    return data


class CreateSessionReq(BaseModel):
    title: str = "Flag #1"
    difficulty: str = "easy"
    flag_pattern: str = r"CTF\{[^}\s]+\}"


class DemoFileReq(BaseModel):
    session_id: str = "scratch"
    flag_pattern: str = r"CTF\{[^}\s]+\}"


class DomainReq(BaseModel):
    target: str
    flag_pattern: str = r"CTF\{[^}\s]+\}"
    fetch_http: bool = False
    session_id: str | None = None


class GithubReq(BaseModel):
    target: str
    flag_pattern: str = r"CTF\{[^}\s]+\}"
    session_id: str | None = None


class IdentityReq(BaseModel):
    username: str = ""
    email: str = ""
    session_id: str | None = None


class CliJobReq(BaseModel):
    tool: str
    target: str


class DecodeReq(BaseModel):
    text: str
    flag_pattern: str = r"CTF\{[^}\s]+\}"


@app.get("/")
async def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/tools/status")
async def tools_status() -> dict[str, Any]:
    return {
        "exiftool": _find_exiftool() is not None,
        "ffmpeg": _find_ffmpeg() is not None and _find_ffprobe() is not None,
        "zxing": ZXING_AVAILABLE,
        "sherlock": job_manager.tool_available("sherlock"),
        "holehe": job_manager.tool_available("holehe"),
        "cyberchef_offline": CYBERCHEF_PATH.exists(),
        "cyberchef_url": "/static/cyberchef/CyberChef.html" if CYBERCHEF_PATH.exists() else None,
        "python_fallbacks": ["Pillow EXIF", "pypdf", "dnspython", "httpx"],
    }


@app.get("/api/playbook")
async def get_playbook() -> PlainTextResponse:
    if not PLAYBOOK_PATH.exists():
        return PlainTextResponse("Playbook not found yet.", status_code=404)
    return PlainTextResponse(PLAYBOOK_PATH.read_text(encoding="utf-8"))


@app.get("/api/sessions")
async def list_sessions() -> list[dict[str, Any]]:
    sessions: list[dict[str, Any]] = []
    for p in sorted(SESSIONS_DIR.glob("*.json"), key=lambda x: x.stat().st_mtime):
        try:
            sessions.append(json.loads(p.read_text(encoding="utf-8")))
        except Exception:
            continue
    sessions.sort(key=lambda s: s.get("created_at", 0))
    return sessions


@app.post("/api/sessions")
async def create_session(req: CreateSessionReq) -> dict[str, Any]:
    sess = _default_session(title=req.title)
    sess["difficulty"] = req.difficulty
    sess["flag_pattern"] = req.flag_pattern
    return _save_session(sess)


@app.put("/api/sessions/{sid}")
async def update_session(sid: str, payload: dict[str, Any]) -> dict[str, Any]:
    _validate_sid(sid)
    existing = _load_session(sid) if _session_file(sid).exists() else _default_session(sid=sid)
    for key in (
        "title",
        "difficulty",
        "status",
        "flag_pattern",
        "flag_value",
        "elapsed_sec",
        "targets",
        "leads",
        "notes",
        "results",
    ):
        if key in payload:
            existing[key] = payload[key]
    existing["id"] = sid
    return _save_session(existing)


@app.delete("/api/sessions/{sid}")
async def delete_session(sid: str) -> dict[str, str]:
    path = _session_file(sid)
    if path.exists():
        path.unlink()
    files_dir = SESSIONS_DIR / _validate_sid(sid)
    if files_dir.exists() and files_dir.is_dir():
        shutil.rmtree(files_dir, ignore_errors=True)
    return {"deleted": sid}


@app.get("/api/sessions/{sid}/export")
async def export_session_markdown(sid: str) -> PlainTextResponse:
    s = _load_session(sid)
    targets = s.get("targets", {})
    leads_lines = "\n".join(
        f"- [{l.get('status', 'new').upper()}] `{l.get('type', 'note')}`: `{l.get('value', '')}`"
        for l in s.get("leads", [])
    ) or "- (none)"
    md = (
        f"# {s.get('title', sid)}\n\n"
        f"- **Status:** {s.get('status')} | **Difficulty:** {s.get('difficulty')} | **Elapsed:** {s.get('elapsed_sec', 0)}s\n"
        f"- **Flag:** `{s.get('flag_value') or 'UNSOLVED'}`\n\n"
        f"## Targets\n"
        f"- Username: `{targets.get('username', '')}`\n"
        f"- Email: `{targets.get('email', '')}`\n"
        f"- Domain/IP: `{targets.get('domain', '')}`\n"
        f"- Coords: `{targets.get('coords', '')}`\n"
        f"- Keyword: `{targets.get('keyword', '')}`\n\n"
        f"## Leads\n{leads_lines}\n\n"
        f"## Notes\n{s.get('notes', '')}\n"
    )
    return PlainTextResponse(md, media_type="text/markdown")


@app.get("/api/sessions/{sid}/files/frames/{filename}")
async def get_session_frame(sid: str, filename: str) -> FileResponse:
    clean_sid = _validate_sid(sid)
    safe_name = Path(filename).name
    if not safe_name or safe_name != filename or safe_name in (".", ".."):
        raise HTTPException(status_code=400, detail="Invalid filename")
    target = (SESSIONS_DIR / clean_sid / "files" / "frames" / safe_name).resolve()
    base = (SESSIONS_DIR / clean_sid / "files" / "frames").resolve()
    if not str(target).startswith(str(base)) or not target.is_file():
        raise HTTPException(status_code=404, detail="Frame not found")
    return FileResponse(target)


@app.get("/api/sessions/{sid}/files/{filename}")
async def get_session_file(sid: str, filename: str) -> FileResponse:
    clean_sid = _validate_sid(sid)
    safe_name = Path(filename).name
    if not safe_name or safe_name != filename or safe_name in (".", ".."):
        raise HTTPException(status_code=400, detail="Invalid filename")
    target = (SESSIONS_DIR / clean_sid / "files" / safe_name).resolve()
    base = (SESSIONS_DIR / clean_sid / "files").resolve()
    if not str(target).startswith(str(base)) or not target.is_file():
        raise HTTPException(status_code=404, detail="File not found")
    return FileResponse(target)


@app.post("/api/triage/file")
async def triage_file(
    file: UploadFile = File(...),
    session_id: str = Form("scratch"),
    flag_pattern: str = Form(r"CTF\{[^}\s]+\}"),
) -> dict[str, Any]:
    sid = _validate_sid(session_id)
    upload_dir = SESSIONS_DIR / sid / "files"
    upload_dir.mkdir(parents=True, exist_ok=True)
    safe_name = Path(file.filename or "artifact.bin").name
    dest = upload_dir / safe_name
    content = await file.read()
    dest.write_bytes(content)
    frames_dir = upload_dir / "frames"
    res = analyze_file(dest, flag_pattern=flag_pattern, frames_dir=frames_dir)
    res["file_url"] = f"/api/sessions/{sid}/files/{safe_name}"
    for fr in res.get("video_frames") or []:
        fr["url"] = f"/api/sessions/{sid}/files/frames/{fr['filename']}"
    return res


@app.post("/api/triage/file/demo")
async def triage_file_demo(req: DemoFileReq) -> dict[str, Any]:
    """Generate a synthetic OSINT JPEG with EXIF GPS, metadata IOCs, and trailing bytes."""
    sid = _validate_sid(req.session_id)
    upload_dir = SESSIONS_DIR / sid / "files"
    upload_dir.mkdir(parents=True, exist_ok=True)
    safe_name = "sample_evidence.jpg"
    dest = upload_dir / safe_name

    img = Image.new("RGB", (96, 96), color=(24, 32, 42))
    exif = Image.Exif()
    exif[ExifTags.Base.ImageDescription] = (
        "Field capture - contact analyst@example.org | ref: https://example.com"
    )
    exif[ExifTags.Base.Artist] = "@field_scout"
    exif[ExifTags.Base.Make] = "CasebookDemoCam"
    rational = TiffImagePlugin.IFDRational
    exif[ExifTags.IFD.GPSInfo] = {
        1: "N",
        2: (rational(37, 1), rational(46, 1), rational(2964, 100)),
        3: "W",
        4: (rational(122, 1), rational(25, 1), rational(984, 100)),
    }
    buf = io.BytesIO()
    img.save(buf, format="JPEG", exif=exif.tobytes())
    dest.write_bytes(buf.getvalue() + b"\nCTF{exif_and_trailing_demo}\n")
    res = analyze_file(dest, flag_pattern=req.flag_pattern)
    res["file_url"] = f"/api/sessions/{sid}/files/{safe_name}"
    return res


@app.post("/api/triage/domain")
async def triage_domain(req: DomainReq) -> dict[str, Any]:
    return await analyze_domain(
        req.target, flag_pattern=req.flag_pattern, fetch_http=req.fetch_http
    )


@app.post("/api/triage/github")
async def triage_github(req: GithubReq) -> dict[str, Any]:
    return await analyze_github(req.target, flag_pattern=req.flag_pattern)


@app.post("/api/triage/identity")
async def triage_identity(req: IdentityReq) -> dict[str, Any]:
    sites_task = check_top_ctf_sites(req.username) if req.username.strip() else None
    grav_task = check_gravatar(req.email) if req.email.strip() else None

    sites = await sites_task if sites_task else []
    grav = await grav_task if grav_task else {}
    return {"username": req.username.strip(), "sites": sites, "gravatar": grav}


@app.post("/api/jobs/cli")
async def start_cli_job(req: CliJobReq) -> dict[str, Any]:
    try:
        return job_manager.start_cli_job(req.tool, req.target)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.get("/api/jobs/{job_id}")
async def get_cli_job(job_id: str) -> dict[str, Any]:
    job = job_manager.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    return job


@app.post("/api/decode")
async def run_decode(req: DecodeReq) -> dict[str, Any]:
    return decode_text(req.text, flag_pattern=req.flag_pattern)


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
