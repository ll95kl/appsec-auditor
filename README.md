# Live Web Security Posture Auditor

Read-only (GET/HEAD/OPTIONS) posture scanner for sites you own. Ships as a **Windows 11 desktop app**
(Tauri v2 shell + static Next.js UI + compiled Python sidecar) and still runs as a plain web app for development.

```
Posture Auditor.exe (Tauri/Rust + WebView2)
 ├─ picks a free 127.0.0.1 port, spawns  appsec-backend.exe  (hidden), waits for /health
 ├─ opens the 1280x850 window, injects  window.__APPSEC_API_URL__  and a per-launch API token
 └─ on exit: kills the sidecar process tree
frontend/out  (static HTML/CSS/JS)  ──HTTP──▶  appsec-backend.exe (FastAPI, loopback only)
```

## Build the Windows installer (one command)

Prerequisites on the build machine (Windows 11):

| Tool | Notes |
|---|---|
| Python 3.10+ | on PATH |
| Node.js 20 LTS | includes npm |
| Rust (MSVC) | https://rustup.rs, plus Visual Studio Build Tools with **Desktop development with C++** |
| Internet access | first build only (packages, WiX/NSIS, WebView2 offline installer) |

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\build-windows.ps1                 # or: -Bundle msi | nsis, -SkipBackend, -SkipFrontend
```

The script (1) compiles the sidecar with PyInstaller and smoke-tests it, (2) exports the Next.js frontend to
`frontend\out`, (3) installs the Tauri CLI, (4) builds the installers. Results are copied to `release\`:
`Posture Auditor_0.1.0_x64_en-US.msi` and `Posture Auditor_0.1.0_x64-setup.exe` (names may vary slightly by Tauri version).
The setup .exe embeds the sidecar, the static UI and the WebView2 offline installer, so the target PC needs no Python,
Node, Rust or download. (It is much larger because of the embedded WebView2.)

### The same steps by hand
```powershell
cd backend
python -m venv .venv-build; .\.venv-build\Scripts\Activate.ps1
pip install -r requirements.txt pyinstaller
python build_backend.py --smoke        # -> dist\appsec-backend.exe, staged in ..\src-tauri\binaries\
cd ..\frontend;  npm ci; npm run build # -> frontend\out
cd ..;           npm install; npm run tauri -- build
```

## Runtime behaviour
- Data lives in `%APPDATA%\AppSecAuditor\`: `reports\*.json`, `logs\backend.log`, `secret.key` (per-install ownership-token secret), `verified_hosts.json`.
- The backend binds **127.0.0.1 only** (refuses other hosts). The port is chosen at launch.
- Allowed web origins: `tauri://localhost`, `http://tauri.localhost`, `https://tauri.localhost`, `http://localhost:3000` (override with `APPSEC_CORS_ORIGINS`).
- Every request needs the per-launch `X-AppSec-Token`, so other local processes or web pages cannot drive scans.
- Closing the window stops the backend. If the shell crashes, the sidecar exits on its own (parent-PID watchdog).
- Demo target runs inside the backend process on 127.0.0.1:8808.

## Development
Browser mode (no Rust needed):
```powershell
cd backend; pip install -r requirements.txt; python main.py          # http://127.0.0.1:8000, data in backend\data
cd frontend; copy .env.example .env.local; npm install; npm run dev  # http://localhost:3000
```
Desktop shell against a backend you started yourself (build the sidecar once first so `externalBin` exists):
```powershell
python backend\main.py --port 8765
$env:APPSEC_BACKEND_PORT = 8765; cd frontend; npm run dev            # terminal A
$env:APPSEC_BACKEND_PORT = 8765; npm run tauri -- dev                # terminal B (repo root)
```

## Using the app
1. Choose **Quick headers**, **Full audit**, or **Run demo target** (bundled, local only).
2. Enter your URL (including `localhost` / `127.0.0.1` on any port), tick the ownership/legal-responsibility checkbox, and click **Start scan**.
3. **Run History** lists past scans with score deltas; the **Drift vs previous** tab shows New / Resolved findings.
Profiles: `quick_headers` = headers, TLS, robots.txt/security.txt; `full_audit` = everything.

## API (unchanged)
`GET /health`, `GET /profiles`, `POST /verify/challenge`, `POST /verify/check`, `POST /scan`,
`GET /reports`, `GET /reports/{id}`, `GET /reports/{id}/diff`, `GET /reports/{id}/export?format=markdown|sarif|patches`.
`ScanReport` is versioned (schema 1.1.0); `new.diff_from_previous(old)` compares runs.

## Troubleshooting
| Symptom | Fix |
|---|---|
| Splash shows an error | Read `%APPDATA%\AppSecAuditor\logs\backend.log`; security software may be blocking the sidecar |
| Windows SmartScreen warning | The installer is unsigned; sign it (code-signing cert) for distribution |
| Antivirus flags `appsec-backend.exe` | Common for PyInstaller one-file builds; allow-list it or sign the binary |
| Main window is blank | In `src-tauri\tauri.conf.json` set `"csp": null` temporarily; if the UI then loads, the CSP needs adjusting |
| `externalBin` / "resource path not found" at build | Run `python backend\build_backend.py` first (stages `src-tauri\binaries\appsec-backend-<triple>.exe`) |

## Safety guardrails
GET/HEAD/OPTIONS only (enforced in `net.py`), host allow-list, non-public IP blocklist (loopback allowed only for literal localhost targets), ownership verification, per-target acknowledgment,
2 MB body cap, 4 req/s, 400-request budget. Supabase checks read at most one row per table and store column names only.

## Known limits
Static bundle analysis only (no headless browser); DNS-rebinding gap between IP check and connect; TLS 1.0/1.1 probing
depends on local OpenSSL; Supabase object listing (POST) is not tested; GET probes of `/api/*` skip destructive-looking names.
