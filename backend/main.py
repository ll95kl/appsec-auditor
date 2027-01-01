"""FastAPI entrypoint: verification gate, scan profiles, versioned reports, diffs, exports."""
import argparse
import asyncio
import hmac
import logging
import logging.handlers
import os
import secrets
import socket
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel

import exporters
import scanner_api_supabase
import scanner_bundles
import scanner_headers
from models import Category, ReportDiff, ScanContext, ScanReport, SCHEMA_VERSION
from net import SafeClient
from patch_generator import attach_remediations
from target_verifier import DEMO_ORIGIN, VerificationError, normalize, token_for, verify_target, TXT_LABEL, WELL_KNOWN

HERE = Path(__file__).parent


def _data_dir() -> Path:
    if os.environ.get("APPSEC_DATA_DIR"):
        return Path(os.environ["APPSEC_DATA_DIR"])
    if os.name == "nt" and os.environ.get("APPDATA"):
        return Path(os.environ["APPDATA"]) / "AppSecAuditor"  # %APPDATA%\AppSecAuditor
    if getattr(sys, "frozen", False):
        return Path.home() / ".appsec-auditor"
    return HERE / "data"


DATA_DIR = _data_dir()
os.environ.setdefault("APPSEC_DATA_DIR", str(DATA_DIR))  # shared with target_verifier
REPORT_DIR = Path(os.environ.get("APPSEC_REPORT_DIR", DATA_DIR / "reports"))
API_TOKEN = os.environ.get("APPSEC_API_TOKEN", "")  # set per launch by the desktop shell; empty = not enforced (dev)
DEFAULT_ORIGINS = "http://localhost:3000,tauri://localhost,http://tauri.localhost,https://tauri.localhost"


def _ensure_secret() -> None:
    """Per-install HMAC secret for ownership tokens (unless APPSEC_SECRET is provided)."""
    if os.environ.get("APPSEC_SECRET"):
        return
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    f = DATA_DIR / "secret.key"
    if not f.exists():
        f.write_text(secrets.token_hex(32))
    os.environ["APPSEC_SECRET"] = f.read_text().strip()


_ensure_secret()

app = FastAPI(title="Live Web Security Posture Auditor", version=SCHEMA_VERSION)


@app.middleware("http")
async def require_token(request: Request, call_next):
    """Blocks other local processes / web pages from driving scans. /health and CORS preflights are exempt."""
    if API_TOKEN and request.method != "OPTIONS" and request.url.path != "/health":
        sent = request.headers.get("x-appsec-token", "").encode()
        if not hmac.compare_digest(sent, API_TOKEN.encode()):
            return JSONResponse({"detail": "Missing or invalid API token"}, status_code=401)
    return await call_next(request)


# Added AFTER the token middleware so CORS is outermost and 401s still carry CORS headers.
app.add_middleware(
    CORSMiddleware,
    allow_origins=os.environ.get("APPSEC_CORS_ORIGINS", DEFAULT_ORIGINS).split(","),
    allow_methods=["GET", "POST"], allow_headers=["*"])
COOLDOWN_S = 20  # min seconds between scans of the same external host


@dataclass(frozen=True)
class ProfileConfig:
    description: str
    modules: tuple
    categories: tuple


PROFILES = {
    "quick_headers": ProfileConfig(
        "HTTP security headers, TLS certificate hygiene, robots.txt / security.txt. No deep asset inspection.",
        ("edge_quick",), (Category.EDGE,)),
    "full_audit": ProfileConfig(
        "All modules: edge + deep edge, client bundles, API & Supabase surface.",
        ("edge_quick", "edge_deep", "bundles", "api_supabase"), (Category.EDGE, Category.BUNDLE, Category.API)),
}
MODULES = {"edge_quick": scanner_headers.scan_quick, "edge_deep": scanner_headers.scan_deep,
           "bundles": scanner_bundles.scan_bundles, "api_supabase": scanner_api_supabase.scan_api_supabase}

REPORTS: dict[str, ScanReport] = {}
_last_scan: dict[str, float] = {}


def _load_reports() -> None:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    for p in REPORT_DIR.glob("*.json"):
        try:
            r = ScanReport.model_validate_json(p.read_text())
            REPORTS[r.scan_id] = r
        except Exception:
            pass


_load_reports()


def ensure_demo_running() -> None:
    """Start the bundled demo target in-process (works inside a PyInstaller exe too)."""
    def up() -> bool:
        with socket.socket() as sk:
            sk.settimeout(0.5)
            return sk.connect_ex(("127.0.0.1", 8808)) == 0
    if up():
        return
    import uvicorn
    from demo_target.app import app as demo_app
    server = uvicorn.Server(uvicorn.Config(demo_app, host="127.0.0.1", port=8808, log_config=None, server_header=False))
    threading.Thread(target=server.run, daemon=True, name="demo-target").start()
    for _ in range(50):
        time.sleep(0.1)
        if up():
            return
    raise RuntimeError("Demo target failed to start")


async def run_scan(url: Optional[str], profile: str, demo: bool, acknowledged: bool = False) -> ScanReport:
    cfg = PROFILES[profile]
    if demo:
        await asyncio.to_thread(ensure_demo_running)
        url = DEMO_ORIGIN
    if not url:
        raise VerificationError("url is required unless demo=true")
    if not demo and not acknowledged:
        raise VerificationError("Confirm you own or are authorized to audit this target before scanning")
    vt = await verify_target(url, demo=demo, acknowledged=acknowledged)  # <- authorization gate; nothing is fetched before this passes
    if vt.mode == "verified":
        if time.monotonic() - _last_scan.get(vt.host, -1e9) < COOLDOWN_S:
            raise PermissionError(f"Rate limit: wait {COOLDOWN_S}s between scans of {vt.host}")
        _last_scan[vt.host] = time.monotonic()

    report = ScanReport(profile=profile, target=vt.origin, target_mode=vt.mode,
                        verification_method=vt.method, ownership_acknowledged=acknowledged,
                        categories_covered=list(cfg.categories))
    ctx = ScanContext(origin=vt.origin, demo=vt.mode in ("demo", "local"))
    client = SafeClient(vt.origin, allow_loopback=ctx.demo)
    try:
        for name in cfg.modules:
            try:
                report.findings += await MODULES[name](client, ctx)
                report.modules_run.append(name)
            except Exception as e:  # one failing module must not sink the report
                ctx.notes.append(f"module {name} failed: {type(e).__name__}: {e}")
    finally:
        await client.aclose()
    uniq = {f.fingerprint: f for f in report.findings}
    report.findings = list(uniq.values())
    attach_remediations(report.findings, ctx)
    report.notes = ctx.notes + [f"requests issued: {client.count}"]
    report.finalize()
    REPORTS[report.scan_id] = report
    (REPORT_DIR / f"{report.scan_id}.json").write_text(report.model_dump_json(indent=2))
    return report


class ScanRequest(BaseModel):
    url: Optional[str] = None
    profile: Literal["quick_headers", "full_audit"] = "quick_headers"
    demo: bool = False
    acknowledged: bool = False  # ownership / legal-responsibility confirmation


class UrlRequest(BaseModel):
    url: str


@app.get("/health")
def health():
    return {"status": "ok", "schema_version": SCHEMA_VERSION}


@app.get("/profiles")
def profiles():
    return {k: {"description": v.description, "modules": v.modules} for k, v in PROFILES.items()}


@app.post("/verify/challenge")
def challenge(req: UrlRequest):
    try:
        origin, host = normalize(req.url)
    except VerificationError as e:
        raise HTTPException(400, str(e))
    t = token_for(host)
    return {"host": host, "token": t,
            "dns_txt": {"name": f"{TXT_LABEL}.{host}", "value": t},
            "well_known": {"url": origin + WELL_KNOWN, "content": t}}


@app.post("/verify/check")
async def check(req: UrlRequest):
    try:
        vt = await verify_target(req.url)
    except VerificationError as e:
        return {"verified": False, "detail": str(e)}
    return {"verified": True, "method": vt.method, "origin": vt.origin}


@app.post("/scan", response_model=ScanReport)
async def scan(req: ScanRequest):
    try:
        return await run_scan(req.url, req.profile, req.demo, req.acknowledged)
    except VerificationError as e:
        raise HTTPException(403, str(e))
    except PermissionError as e:
        raise HTTPException(429, str(e))


def _get(scan_id: str) -> ScanReport:
    if scan_id not in REPORTS:
        raise HTTPException(404, "Unknown scan_id")
    return REPORTS[scan_id]


def find_previous(r: ScanReport) -> Optional[ScanReport]:
    c = [x for x in REPORTS.values() if x.target == r.target and x.profile == r.profile
         and x.started_at < r.started_at and x.scan_id != r.scan_id]
    return max(c, key=lambda x: x.started_at) if c else None


@app.get("/reports")
def list_reports(target: Optional[str] = None):
    rows = sorted((r for r in REPORTS.values() if not target or r.target == target), key=lambda r: r.started_at)
    return [{"scan_id": r.scan_id, "target": r.target, "profile": r.profile, "started_at": r.started_at,
             "scores": r.scores, "counts": r.counts()} for r in rows]


@app.get("/reports/{scan_id}", response_model=ScanReport)
def get_report(scan_id: str):
    return _get(scan_id)


@app.get("/reports/{scan_id}/diff", response_model=ReportDiff)
def diff(scan_id: str, previous_id: Optional[str] = None):
    cur = _get(scan_id)
    prev = _get(previous_id) if previous_id else find_previous(cur)
    if prev is None:
        raise HTTPException(404, "No previous report for this target/profile")
    try:
        return cur.diff_from_previous(prev)
    except ValueError as e:
        raise HTTPException(409, str(e))


@app.get("/reports/{scan_id}/export")
def export(scan_id: str, format: Literal["markdown", "sarif", "patches"] = "markdown"):
    r = _get(scan_id)
    if format == "markdown":
        return PlainTextResponse(exporters.to_markdown(r), media_type="text/markdown")
    if format == "sarif":
        return exporters.to_sarif(r)
    return exporters.patch_bundle(r)


# ---------- process entrypoint (dev: `python main.py`; desktop: appsec-backend.exe) ----------
def _watch_parent(pid: int) -> None:
    """Exit when the launching desktop shell dies, so the sidecar can never be orphaned."""
    if os.name == "nt":
        import ctypes
        k32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        h = k32.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
        if h:
            k32.WaitForSingleObject(h, 0xFFFFFFFF)
        os._exit(0)
    while True:
        time.sleep(2)
        try:
            os.kill(pid, 0)
        except OSError:
            os._exit(0)


def _free_port() -> int:
    with socket.socket() as sk:
        sk.bind(("127.0.0.1", 0))
        return sk.getsockname()[1]


def run(argv=None) -> None:
    ap = argparse.ArgumentParser(description="Posture Auditor backend")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000, help="0 = pick a free port")
    ap.add_argument("--parent-pid", type=int, default=0)
    ap.add_argument("--log-file", default=None)
    a = ap.parse_args(argv)
    if a.host not in ("127.0.0.1", "localhost", "::1"):
        ap.error("only loopback binding is allowed")

    frozen = getattr(sys, "frozen", False)
    if frozen or a.log_file:
        path = Path(a.log_file) if a.log_file else DATA_DIR / "logs" / "backend.log"
        path.parent.mkdir(parents=True, exist_ok=True)
        handler: logging.Handler = logging.handlers.RotatingFileHandler(path, maxBytes=1_000_000, backupCount=3)
        logging.basicConfig(level=logging.INFO, handlers=[handler], format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    else:
        logging.basicConfig(level=logging.INFO)

    port = a.port or _free_port()
    if a.parent_pid:
        threading.Thread(target=_watch_parent, args=(a.parent_pid,), daemon=True, name="parent-watch").start()
    if sys.stdout:
        print(f"APPSEC_PORT={port}", flush=True)
    import uvicorn
    uvicorn.run(app, host=a.host, port=port, log_config=None)


if __name__ == "__main__":
    run()
