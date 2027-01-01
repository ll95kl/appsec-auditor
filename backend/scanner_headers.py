"""Module 1: edge, TLS, HTTP headers, discovery files, CORS, cookies, exposed metadata."""
import asyncio
import re
import secrets
import socket
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

from models import Category, Finding, ScanContext, Severity as S
from net import Resp, SafeClient
from target_verifier import VerificationError, assert_safe_host

PROBE_ORIGIN = "https://audit-probe.invalid"


def _f(rule, title, sev, loc, evidence="", desc=""):
    return Finding(rule_id=rule, title=title, severity=sev, category=Category.EDGE,
                   location=loc, evidence=evidence, description=desc)


# ---------- quick profile ----------
def check_security_headers(r: Resp, https: bool) -> list[Finding]:
    h, fs = r.headers, []
    csp = h.get("content-security-policy")
    if not csp:
        fs.append(_f("hdr.csp.missing", "Content-Security-Policy header missing", S.MEDIUM, "/",
                     "no CSP header", "CSP limits script execution and is the main XSS mitigation."))
    else:
        dirs = {d.split()[0].lower(): d.split()[1:] for d in csp.split(";") if d.strip()}
        script = dirs.get("script-src", dirs.get("default-src"))
        bad = ["no script-src/default-src"] if script is None else [
            t for t in script if t in ("'unsafe-inline'", "'unsafe-eval'", "*", "http:", "data:")]
        if bad:
            fs.append(_f("hdr.csp.weak", "Weak Content-Security-Policy", S.MEDIUM, "/",
                         "script policy permits: " + ", ".join(bad)))
    if https:
        hsts = h.get("strict-transport-security")
        if not hsts:
            fs.append(_f("hdr.hsts.missing", "Strict-Transport-Security missing", S.MEDIUM, "/", "no HSTS header"))
        else:
            m = re.search(r"max-age=(\d+)", hsts, re.I)
            if not m or int(m.group(1)) < 15552000:
                fs.append(_f("hdr.hsts.weak", "HSTS max-age below 180 days", S.LOW, "/", hsts))
    if not h.get("x-frame-options") and "frame-ancestors" not in (csp or "").lower():
        fs.append(_f("hdr.xfo.missing", "Clickjacking protection missing", S.MEDIUM, "/",
                     "no X-Frame-Options and no CSP frame-ancestors"))
    if h.get("x-content-type-options", "").lower() != "nosniff":
        fs.append(_f("hdr.xcto.missing", "X-Content-Type-Options: nosniff missing", S.LOW, "/"))
    if not h.get("referrer-policy"):
        fs.append(_f("hdr.referrer.missing", "Referrer-Policy missing", S.LOW, "/"))
    leaks = [f"{k}: {h[k]}" for k in ("server", "x-powered-by") if h.get(k) and (
        k == "x-powered-by" or re.search(r"\d+\.\d+", h[k]))]
    if leaks:
        fs.append(_f("hdr.server.version", "Server technology/version disclosed", S.LOW, "/", "; ".join(leaks)))
    return fs


async def check_https_redirect(client: SafeClient, origin: str) -> list[Finding]:
    p = urlsplit(origin)
    if p.scheme != "https" or p.port:
        return []
    r = await client.request("GET", f"http://{p.hostname}/")
    if r.status == 0:
        return []
    if r.status in (301, 302, 307, 308) and r.headers.get("location", "").startswith("https://"):
        return []
    return [_f("tls.http_no_redirect", "HTTP does not redirect to HTTPS", S.MEDIUM, "/", f"http:// returned {r.status}")]


def _tls_probe(host: str, port: int) -> dict:
    ip = assert_safe_host(host)[0]  # connect to the validated IP (no second DNS lookup)
    with socket.create_connection((ip, port), timeout=8) as s:
        with ssl.create_default_context().wrap_socket(s, server_hostname=host) as t:
            info = {"version": t.version(), "cipher": t.cipher()[0],
                    "not_after": ssl.cert_time_to_seconds(t.getpeercert()["notAfter"])}
    legacy = []
    for name, ver in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        try:  # handshake-only; fails harmlessly if the local OpenSSL cannot speak the legacy version
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
            c.minimum_version = c.maximum_version = ver
            with socket.create_connection((ip, port), timeout=5) as s, c.wrap_socket(s, server_hostname=host):
                legacy.append(name)
        except Exception:
            pass
    info["legacy"] = legacy
    return info


async def check_tls(origin: str, ctx: ScanContext) -> list[Finding]:
    p = urlsplit(origin)
    if p.scheme != "https":
        if ctx.demo:
            ctx.notes.append("TLS checks skipped: local target over plain HTTP")
            return []
        return [_f("tls.no_https", "Site served over plain HTTP", S.HIGH, "/", origin)]
    try:
        info = await asyncio.to_thread(_tls_probe, p.hostname, p.port or 443)
    except ssl.SSLCertVerificationError as e:
        return [_f("tls.cert.invalid", "TLS certificate failed validation", S.HIGH, "/", str(e.verify_message))]
    except (OSError, VerificationError) as e:
        ctx.notes.append(f"TLS probe failed: {type(e).__name__}")
        return []
    fs = []
    if info["legacy"]:
        fs.append(_f("tls.legacy", "Legacy TLS versions accepted", S.HIGH, "/", ", ".join(info["legacy"])))
    elif info["version"] in ("TLSv1", "TLSv1.1"):
        fs.append(_f("tls.legacy", "Legacy TLS negotiated", S.HIGH, "/", info["version"]))
    if re.search(r"RC4|3DES|DES-CBC|NULL|EXPORT|MD5", info["cipher"]):
        fs.append(_f("tls.cipher.weak", "Weak cipher suite negotiated", S.HIGH, "/", info["cipher"]))
    days = (info["not_after"] - time.time()) / 86400
    if days < 0:
        fs.append(_f("tls.cert.expiring", "TLS certificate expired", S.CRITICAL, "/", f"expired {-days:.0f} days ago"))
    elif days < 30:
        fs.append(_f("tls.cert.expiring", "TLS certificate expires soon", S.HIGH if days < 14 else S.MEDIUM,
                     "/", f"{days:.0f} days remaining"))
    return fs


async def check_discovery(client: SafeClient, origin: str) -> list[Finding]:
    fs = []
    rb = await client.request("GET", origin + "/robots.txt")
    if rb.status == 200 and not rb.is_html:
        bad = [l.strip() for l in rb.text.splitlines()
               if re.match(r"(?i)disallow:\s*/\S*(admin|internal|backup|private|staging|secret)", l.strip())]
        if bad:
            fs.append(_f("disc.robots.sensitive_paths", "robots.txt advertises sensitive paths", S.LOW,
                         "/robots.txt", "; ".join(bad[:5])))
    else:
        fs.append(_f("disc.robots.missing", "robots.txt not found", S.INFO, "/robots.txt"))
    found = None
    for path in ("/.well-known/security.txt", "/security.txt"):
        r = await client.request("GET", origin + path)
        if r.status == 200 and not r.is_html and "contact:" in r.text.lower():
            found = r
            break
    if not found:
        fs.append(_f("disc.security_txt.missing", "security.txt not found (RFC 9116)", S.LOW,
                     "/.well-known/security.txt", "no valid security.txt with a Contact field"))
    else:
        m = re.search(r"(?im)^expires:\s*(\S+)", found.text)
        try:
            exp = datetime.fromisoformat(m.group(1).replace("Z", "+00:00")) if m else None
        except ValueError:
            exp = None
        if exp is None or exp < datetime.now(timezone.utc):
            fs.append(_f("disc.security_txt.incomplete", "security.txt Expires missing or in the past", S.LOW,
                         "/.well-known/security.txt", m.group(1) if m else "no Expires field"))
    return fs


async def scan_quick(client: SafeClient, ctx: ScanContext) -> list[Finding]:
    home = await client.request("GET", ctx.origin + "/")
    ctx.home = home
    if home.error:
        ctx.notes.append(f"Home page unreachable: {home.error}")
        return []
    https = ctx.origin.startswith("https://")
    fs = check_security_headers(home, https)
    fs += await check_https_redirect(client, ctx.origin)
    fs += await check_tls(ctx.origin, ctx)
    fs += await check_discovery(client, ctx.origin)
    return fs


# ---------- full audit (deep edge checks) ----------
def cors_findings(r: Resp, loc: str) -> list[Finding]:
    acao = r.headers.get("access-control-allow-origin")
    creds = r.headers.get("access-control-allow-credentials", "").lower() == "true"
    if not acao:
        return []
    ev = f"ACAO={acao}; ACAC={creds}"
    if acao == PROBE_ORIGIN and creds:
        return [_f("cors.reflect_credentials", "CORS reflects arbitrary Origin with credentials", S.HIGH, loc, ev)]
    if acao == PROBE_ORIGIN:
        return [_f("cors.reflect_origin", "CORS reflects arbitrary Origin", S.MEDIUM, loc, ev)]
    if acao == "*":
        return [_f("cors.wildcard", "CORS allows any origin", S.MEDIUM if creds else S.LOW, loc, ev)]
    return []


def cookie_findings(r: Resp, https: bool) -> list[Finding]:
    fs = []
    for raw in r.headers.get_list("set-cookie"):
        name = raw.split("=", 1)[0].strip()
        attrs = raw.lower()
        miss = []
        if "httponly" not in attrs:
            miss.append("HttpOnly")
        if https and "secure" not in attrs:
            miss.append("Secure")
        if "samesite" not in attrs:
            miss.append("SameSite")
        if miss:
            sensitive = re.search(r"sess|auth|token|jwt|sid", name, re.I)
            sev = S.MEDIUM if sensitive and "SameSite" != miss[0] else S.LOW
            fs.append(_f("cookie.flags", f"Cookie '{name}' missing security flags", sev, f"cookie:{name}",
                         "missing " + ", ".join(miss)))
    return fs


GENERIC_DEBUG = ["/debug", "/_debug", "/api/debug", "/__debug__/"]
MARKER_PATHS = {"/server-status": "Apache Server Status", "/actuator/env": "propertySources",
                "/phpinfo.php": "PHP Version"}


async def scan_deep(client: SafeClient, ctx: ScanContext) -> list[Finding]:
    o, fs = ctx.origin, []
    if ctx.home is None:
        ctx.home = await client.request("GET", o + "/")
    pre = await client.request("OPTIONS", o + "/", {"Origin": PROBE_ORIGIN, "Access-Control-Request-Method": "GET"})
    fs += cors_findings(pre, "/")
    if not ctx.home.error:
        fs += cookie_findings(ctx.home, o.startswith("https://"))

    g = await client.request("GET", o + "/.git/HEAD")
    if g.status == 200 and g.text.startswith("ref:"):
        fs.append(_f("exposed.git", "Git repository metadata exposed", S.CRITICAL, "/.git/HEAD", "HEAD file readable"))
    for path in ("/.env", "/.env.local", "/.env.production"):
        r = await client.request("GET", o + path)
        if r.status == 200 and not r.is_html and re.search(r"(?m)^[A-Z][A-Z0-9_]{2,}=", r.text):
            fs.append(_f("exposed.env", "Environment file publicly readable", S.CRITICAL, path,
                         "KEY=VALUE lines present (values not recorded)"))
    base = await client.request("GET", f"{o}/_appsec_nf_{secrets.token_hex(4)}")  # soft-404 baseline
    for path in GENERIC_DEBUG:
        r = await client.request("GET", o + path)
        if r.status == 200 and base.status != 200 and not r.is_html:
            fs.append(_f("exposed.debug", "Debug endpoint publicly reachable", S.MEDIUM, path, f"200 {r.ctype}"))
    for path, marker in MARKER_PATHS.items():
        r = await client.request("GET", o + path)
        if r.status == 200 and marker in r.text:
            fs.append(_f("exposed.debug", "Diagnostic endpoint publicly reachable", S.HIGH, path, marker))
    return fs
