"""Compile the backend into dist/appsec-backend(.exe) and stage it for Tauri.

    python build_backend.py            # build + copy to ../src-tauri/binaries/appsec-backend-<triple>.exe
    python build_backend.py --smoke    # also launch it and check /health + a demo scan
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).parent.resolve()
TAURI_BIN = HERE.parent / "src-tauri" / "binaries"
EXT = ".exe" if sys.platform == "win32" else ""


def host_triple() -> str:
    try:
        out = subprocess.run(["rustc", "-vV"], capture_output=True, text=True, check=True).stdout
        for line in out.splitlines():
            if line.startswith("host:"):
                return line.split(":", 1)[1].strip()
    except Exception:
        pass
    return "x86_64-pc-windows-msvc"


def smoke(exe: Path) -> None:
    with socket_free_port() as port:
        pass
    env = dict(os.environ, APPSEC_DATA_DIR=tempfile.mkdtemp(prefix="appsec-smoke-"), APPSEC_API_TOKEN="smoke")
    flags = 0x08000000 if sys.platform == "win32" else 0  # CREATE_NO_WINDOW
    proc = subprocess.Popen([str(exe), "--port", str(port), "--parent-pid", str(os.getpid())], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=flags)
    try:
        base = f"http://127.0.0.1:{port}"
        for _ in range(120):
            try:
                if json.load(urllib.request.urlopen(base + "/health", timeout=2))["status"] == "ok":
                    break
            except Exception:
                time.sleep(0.5)
        else:
            sys.exit("SMOKE FAILED: /health never responded")
        req = urllib.request.Request(base + "/scan", data=b'{"demo":true,"profile":"quick_headers"}',
                                     headers={"Content-Type": "application/json", "X-AppSec-Token": "smoke"})
        rep = json.load(urllib.request.urlopen(req, timeout=60))
        print(f"smoke OK: {len(rep['findings'])} findings, overall score {rep['scores']['overall']}")
    finally:
        if sys.platform == "win32":
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True)
        proc.terminate()


class socket_free_port:
    def __enter__(self):
        import socket
        self.s = socket.socket()
        self.s.bind(("127.0.0.1", 0))
        return self.s.getsockname()[1]

    def __exit__(self, *a):
        self.s.close()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-copy", action="store_true")
    ap.add_argument("--smoke", action="store_true")
    a = ap.parse_args()
    import PyInstaller.__main__ as pyi
    pyi.run([str(HERE / "appsec-backend.spec"), "--noconfirm", "--clean",
             "--distpath", str(HERE / "dist"), "--workpath", str(HERE / "build")])
    exe = HERE / "dist" / f"appsec-backend{EXT}"
    if not exe.exists():
        sys.exit(f"PyInstaller did not produce {exe}")
    print(f"built {exe} ({exe.stat().st_size / 1e6:.1f} MB)")
    if a.smoke:
        smoke(exe)
    if not a.no_copy:
        TAURI_BIN.mkdir(parents=True, exist_ok=True)
        dest = TAURI_BIN / f"appsec-backend-{host_triple()}{EXT}"
        shutil.copy2(exe, dest)
        print(f"staged sidecar -> {dest}")


if __name__ == "__main__":
    main()
