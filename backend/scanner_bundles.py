"""Module 2: client bundle & frontend exposure (static analysis of served assets)."""
import base64
import json
import re
from urllib.parse import urljoin, urlsplit

from models import Category, Finding, ScanContext, Severity as S
from net import SafeClient

MAX_CHUNKS = 25
SCRIPT_SRC = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.I)
INLINE = re.compile(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", re.S | re.I)
NEXT_DATA = re.compile(r'<script id="__NEXT_DATA__"[^>]*>(.*?)</script>', re.S)
JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
SB_URL = [re.compile(r"https://[a-z0-9]{15,30}\.supabase\.(?:co|in)"),
          re.compile(r"SUPABASE_URL[\"']?\s*[:=]\s*[\"'](https?://[^\"']+)[\"']")]
API_ROUTE = re.compile(r"[\"'`](/api/[A-Za-z0-9_\-/]{1,60})[\"'`]")
SECRETS = [
    ("aws_access_key", "AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), S.CRITICAL),
    ("stripe_live", "Stripe live secret key", re.compile(r"\bsk_live_[0-9a-zA-Z]{16,}\b"), S.CRITICAL),
    ("github_token", "GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), S.CRITICAL),
    ("private_key", "Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), S.CRITICAL),
    ("slack_token", "Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), S.HIGH),
    ("openai_key", "OpenAI-style secret key", re.compile(r"\bsk-[A-Za-z0-9]{32,}\b"), S.HIGH),
]
PROTECTED = ["/dashboard", "/admin", "/account", "/settings"]
SENSITIVE_KEYS = {"email", "user", "session", "token", "accesstoken", "role", "phone", "address"}


def _f(rule, title, sev, loc, evidence="", desc="", cat=Category.BUNDLE):
    return Finding(rule_id=rule, title=title, severity=sev, category=cat, location=loc, evidence=evidence, description=desc)


def redact(s: str) -> str:
    return f"{s[:6]}…{s[-4:]} (len {len(s)})"


def jwt_payload(tok: str) -> dict:
    try:
        seg = tok.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
    except Exception:
        return {}


def _keys(o) -> set:
    out = set()
    if isinstance(o, dict):
        for k, v in o.items():
            out.add(k.lower())
            out |= _keys(v)
    elif isinstance(o, list):
        for v in o:
            out |= _keys(v)
    return out


def analyse_blob(path: str, text: str, ctx: ScanContext, fs: list, seen: set) -> None:
    def add(f: Finding):
        key = (f.rule_id, f.location, f.evidence)
        if key not in seen:
            seen.add(key)
            fs.append(f)

    for tok in set(JWT.findall(text)):
        role = jwt_payload(tok).get("role")
        if role == "service_role":
            add(_f("bundle.secret.service_role", "Supabase service_role key in client code", S.CRITICAL,
                   "bundle:service_role", f"{redact(tok)} in {path}",
                   "Bypasses all Row Level Security. Rotate immediately."))
        elif role == "anon" and not ctx.anon_key:
            ctx.anon_key = tok
    for kind, title, rx, sev in SECRETS:
        for m in set(rx.findall(text)):
            add(_f("bundle.secret.generic", f"{title} in client code", sev, f"bundle:{kind}", f"{redact(m)} in {path}"))
    for rx in SB_URL:
        m = rx.search(text)
        if m and not ctx.supabase_url:
            ctx.supabase_url = m.group(m.lastindex or 0)
    for r in API_ROUTE.findall(text):
        if "${" not in r and r not in ctx.api_routes:
            ctx.api_routes.append(r)
    for m in re.finditer(r"addEventListener\(\s*[\"']message[\"']", text):
        if "origin" not in text[m.end():m.end() + 400]:
            add(_f("bundle.postmessage.no_origin", "postMessage handler without origin validation", S.MEDIUM,
                   "bundle:postmessage", f"in {path}", "Any site can send messages to this handler."))
    if re.search(r"location(?:\.href)?\s*=\s*[^;]{0,80}(?:URLSearchParams|searchParams\.get|location\.search)", text):
        add(_f("bundle.redirect.open", "Possible open redirect sink", S.LOW, "bundle:open_redirect", f"in {path}"))
    urls = sorted(set(re.findall(
        r"https?://[a-z0-9.-]*(?:staging|stage|stg|internal|admin|uat)[a-z0-9.-]*\.[a-z]{2,}", text, re.I)))
    if urls:
        add(_f("bundle.internal_url", "Internal/staging URLs hardcoded in client code", S.LOW,
               "bundle:internal_urls", ", ".join(urls[:3]) + f" in {path}"))


async def scan_bundles(client: SafeClient, ctx: ScanContext) -> list[Finding]:
    fs: list[Finding] = []
    seen: set = set()
    home = ctx.home or await client.request("GET", ctx.origin + "/")
    if home.error or home.status != 200:
        ctx.notes.append("bundles: home page not readable; skipped")
        return fs
    blobs = [("/", home.text)] + [("inline", s) for s in INLINE.findall(home.text)]
    netloc = urlsplit(ctx.origin).netloc
    urls = []
    for src in SCRIPT_SRC.findall(home.text):
        u = urljoin(ctx.origin + "/", src)
        if urlsplit(u).netloc == netloc and u not in urls:
            urls.append(u)
    maps = []
    for u in urls[:MAX_CHUNKS]:
        r = await client.request("GET", u)
        if r.status == 200:
            blobs.append((urlsplit(u).path, r.text))
            m = re.search(r"sourceMappingURL=([^\s*]+)", r.text[-500:])
            if m:
                maps.append(urljoin(u, m.group(1)))
    ctx.notes.append(f"bundles: analysed {len(blobs) - 1} script blob(s)")
    for path, text in blobs:
        analyse_blob(path, text, ctx, fs, seen)

    exposed = []
    for mu in maps[:5]:
        if (await client.request("HEAD", mu)).status == 200:
            exposed.append(urlsplit(mu).path)
    if exposed:
        fs.append(_f("exposed.sourcemap", "Production source maps publicly served", S.MEDIUM, "bundle:sourcemaps",
                     ", ".join(exposed), cat=Category.EDGE))

    for path in PROTECTED:
        r = await client.request("GET", ctx.origin + path)
        if r.status != 200 or not r.is_html:
            continue
        m = NEXT_DATA.search(r.text)
        try:
            keys = _keys(json.loads(m.group(1)).get("props", {})) if m else set()
        except ValueError:
            keys = set()
        hit = sorted(keys & SENSITIVE_KEYS)
        if hit:
            fs.append(_f("bundle.ssr.data_leak", f"{path} embeds sensitive data in unauthenticated SSR payload",
                         S.HIGH, f"route:{path}", "keys: " + ", ".join(hit)))
        else:
            fs.append(_f("bundle.ssr.no_server_redirect", f"{path} returns 200 without a server-side auth redirect",
                         S.LOW, f"route:{path}", "verify a client-only guard is not the sole protection"))
    return fs
