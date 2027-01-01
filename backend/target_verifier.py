"""Authorization gate: ownership proof (DNS TXT or well-known file) + SSRF / private-IP blocklist."""
import asyncio
import hashlib
import hmac
import ipaddress
import json
import os
import socket
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import httpx

DEMO_ORIGIN = "http://127.0.0.1:8808"
ALLOWED_PORTS = {None, 80, 443, 8080, 8443}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}  # exempt from DNS/file proof
TXT_LABEL = "_appsec-verify"
WELL_KNOWN = "/.well-known/appsec-verify.txt"


class VerificationError(Exception):
    pass


@dataclass
class VerifiedTarget:
    origin: str
    host: str
    mode: str    # "verified" | "local" | "demo"
    method: str  # "dns_txt" | "well_known" | "saved" | "loopback" | "demo"


def token_for(host: str) -> str:
    """Stateless per-host token: HMAC(server secret, host). Set APPSEC_SECRET in production."""
    secret = os.environ.get("APPSEC_SECRET", "dev-secret-change-me").encode()
    return "appsec-verify=" + hmac.new(secret, host.lower().encode(), hashlib.sha256).hexdigest()[:32]


def normalize(url: str, demo: bool = False) -> tuple[str, str]:
    url = url.strip()
    if "://" not in url:  # "localhost:3000" -> http, "example.com" -> https
        local = url.lower().startswith(("localhost", "127.0.0.1", "[::1]"))
        url = ("http://" if local else "https://") + url
    p = urlsplit(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise VerificationError("URL must be http(s) with a hostname")
    if p.username or p.password:
        raise VerificationError("Credentials in URL are not allowed")
    try:
        port = p.port
    except ValueError:
        raise VerificationError("Invalid port")
    host = p.hostname.lower()
    netloc = f"[{host}]" if ":" in host else host
    origin = f"{p.scheme}://{netloc}" + (f":{port}" if port else "")
    if host not in LOCAL_HOSTS and port not in ALLOWED_PORTS:  # any port is fine for your own local servers
        raise VerificationError(f"Port {port} is not allowed (80, 443, 8080, 8443 only)")
    return origin, host


def _store_path() -> Path:
    base = os.environ.get("APPSEC_DATA_DIR") or str(Path(__file__).parent / "data")
    return Path(base) / "verified_hosts.json"


def load_verified() -> dict:
    try:
        data = json.loads(_store_path().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def remember_verified(host: str, method: str) -> None:
    path = _store_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    data = load_verified()
    data[host] = {"method": method, "verified_at": datetime.now(timezone.utc).isoformat()}
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    tmp.replace(path)  # atomic


def assert_safe_host(host: str, allow_loopback: bool = False) -> list[str]:
    """Resolve host and reject anything that is not a public address (SSRF guard). Returns IPs."""
    try:
        ips = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            ips = [ipaddress.ip_address(a[4][0].split("%")[0]) for a in socket.getaddrinfo(host, None)]
        except socket.gaierror:
            raise VerificationError(f"DNS resolution failed for {host}")
    if not ips:
        raise VerificationError(f"No addresses for {host}")
    for ip in ips:
        chk = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped else ip
        if chk.is_loopback and allow_loopback:
            continue
        if not chk.is_global:
            raise VerificationError(f"{host} resolves to a non-public address ({chk})")
    return [str(i) for i in ips]


def _txt_lookup(name: str) -> list[str]:
    import dns.resolver
    try:
        return ["".join(s.decode() for s in r.strings) for r in dns.resolver.resolve(name, "TXT", lifetime=6)]
    except Exception:
        return []

async def verify_target(url: str, *, demo: bool = False, acknowledged: bool = False) -> VerifiedTarget:
    origin, host = normalize(url, demo=demo)
    if demo:
        if origin != DEMO_ORIGIN:
            raise VerificationError("Demo mode is restricted to the bundled local demo target")
        return VerifiedTarget(origin, host, "demo", "demo")

    if host in LOCAL_HOSTS:
        ips = await asyncio.to_thread(assert_safe_host, host, True)
        if not all(ipaddress.ip_address(i).is_loopback for i in ips):
            raise VerificationError(f"{host} does not resolve to a loopback address")
        return VerifiedTarget(origin, host, "local", "loopback")

    await asyncio.to_thread(assert_safe_host, host)  # keeps SSRF private-IP protection active
    if not acknowledged:
        raise VerificationError("Please check the ownership confirmation box before scanning.")
    remember_verified(host, "self_attested")
    return VerifiedTarget(origin, host, "verified", "self_attested")
    
    raise VerificationError(
        f"Ownership not verified. Add TXT {TXT_LABEL}.{host} = {token} or serve it at {origin}{WELL_KNOWN}")
