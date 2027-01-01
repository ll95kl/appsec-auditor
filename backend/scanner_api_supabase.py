"""Module 3: public API & Supabase/PostgREST surface (unauthenticated, read-only GET/OPTIONS)."""
import re
from urllib.parse import quote

from models import Category, Finding, ScanContext, Severity as S
from net import SafeClient
from scanner_headers import PROBE_ORIGIN, cors_findings

SENSITIVE_TABLE = re.compile(r"user|profile|account|payment|order|invoice|customer|token|secret|session|key|"
                             r"credential|billing|subscription|message|email|address|patient|employee|admin", re.I)
SENSITIVE_COL = re.compile(r"email|phone|password|token|secret|ssn|address|card|iban", re.I)
SENSITIVE_ROUTE = re.compile(r"admin|user|internal|export|account|billing|order|payment|secret|token|debug", re.I)
SKIP_ROUTE = re.compile(r"logout|signout|delete|remove|destroy|webhook|cron|callback|revoke|unsubscribe|checkout", re.I)
LEAK = re.compile(r"Traceback \(most recent|\bat\s+\S+\s+\([^)]*:\d+:\d+\)|SQLSTATE|syntax error at or near|"
                  r"PG::|psycopg|node_modules|/home/\w+|/var/www", re.I)
MAX_TABLES, MAX_ROUTES = 40, 25


def _f(rule, title, sev, loc, evidence="", desc=""):
    return Finding(rule_id=rule, title=title, severity=sev, category=Category.API,
                   location=loc, evidence=evidence, description=desc)


async def scan_supabase(client: SafeClient, ctx: ScanContext) -> list[Finding]:
    fs: list[Finding] = []
    if not (ctx.supabase_url and ctx.anon_key):
        ctx.notes.append("supabase: no URL + anon key found in client bundle; skipped")
        return fs
    base = ctx.supabase_url.rstrip("/")
    try:
        client.allow_host(base)
    except PermissionError as e:
        ctx.notes.append(f"supabase: {e}")
        return fs
    hdr = {"apikey": ctx.anon_key, "Authorization": f"Bearer {ctx.anon_key}", "Accept": "application/json"}
    spec = await client.request("GET", base + "/rest/v1/", hdr)
    tables, rpcs = [], []
    if spec.status == 200:
        try:
            paths = __import__("json").loads(spec.text).get("paths", {})
            tables = [p.strip("/") for p, v in paths.items() if p.count("/") == 1 and "get" in v]
            rpcs = [p.split("/rpc/")[1] for p in paths if p.startswith("/rpc/")]
        except ValueError:
            ctx.notes.append("supabase: OpenAPI schema not parseable")
    else:
        ctx.notes.append(f"supabase: OpenAPI schema not exposed to anon (HTTP {spec.status})")
    ctx.notes.append(f"supabase: {len(tables)} table(s), {len(rpcs)} rpc(s) in public schema")

    for t in tables[:MAX_TABLES]:
        r = await client.request("GET", f"{base}/rest/v1/{quote(t)}?select=*&limit=1", hdr)
        if r.status != 200:
            continue
        try:
            rows = __import__("json").loads(r.text)
        except ValueError:
            continue
        if isinstance(rows, list) and rows:
            cols = list(rows[0].keys())  # column NAMES only; row values are never stored
            sens = SENSITIVE_TABLE.search(t) or any(SENSITIVE_COL.search(c) for c in cols)
            fs.append(_f("api.supabase.table_readable",
                         f"Table '{t}' returns rows to the anon role",
                         S.CRITICAL if sens else S.MEDIUM, f"/rest/v1/{t}",
                         f"anon key read >=1 row; columns: {', '.join(cols[:12])}",
                         "Missing or overly permissive SELECT RLS policy." if sens else
                         "Confirm this table is intended to be public."))
    if rpcs:
        fs.append(_f("api.supabase.rpc_exposed", "RPC functions exposed in public schema", S.LOW, "/rest/v1/rpc",
                     ", ".join(rpcs[:15]), "Not invoked (would require POST). Review EXECUTE grants."))

    b = await client.request("GET", base + "/storage/v1/bucket", hdr)
    if b.status == 200:
        try:
            buckets = __import__("json").loads(b.text)
        except ValueError:
            buckets = []
        if isinstance(buckets, list) and buckets:
            pub = [x.get("name", "?") for x in buckets if x.get("public")]
            fs.append(_f("api.storage.enumerable", "Storage buckets enumerable by anon", S.LOW, "/storage/v1/bucket",
                         f"{len(buckets)} bucket(s) listed"))
            if pub:
                fs.append(_f("api.storage.public_bucket", "Public storage buckets", S.MEDIUM, "/storage/v1/bucket",
                             ", ".join(pub), "Object listing needs POST and was not tested; verify no private assets."))
    return fs


async def scan_api_routes(client: SafeClient, ctx: ScanContext) -> list[Finding]:
    fs: list[Finding] = []
    probed = 0
    for route in ctx.api_routes[:MAX_ROUTES]:
        if SKIP_ROUTE.search(route):
            continue
        probed += 1
        url = ctx.origin + route
        g = await client.request("GET", url)
        if g.status == 0:
            continue
        if 200 <= g.status < 300 and "json" in g.ctype:
            if SENSITIVE_ROUTE.search(route):
                fs.append(_f("api.unauth.access", f"Sensitive-looking API route readable without auth: {route}",
                             S.HIGH, route, f"GET -> {g.status} {g.ctype}, {len(g.text)} bytes"))
            else:
                fs.append(_f("api.unauth.open", f"API route readable without auth: {route}", S.INFO, route,
                             f"GET -> {g.status}"))
        m = LEAK.search(g.text)
        if m:
            fs.append(_f("api.error_leak", f"Error response leaks internals: {route}", S.MEDIUM, route,
                         f"HTTP {g.status}; matched pattern: {m.group(0)[:50]!r}"))
        o = await client.request("OPTIONS", url, {"Origin": PROBE_ORIGIN, "Access-Control-Request-Method": "GET"})
        fs += cors_findings(o, route)
    ctx.notes.append(f"api: probed {probed} route(s) with GET/OPTIONS")
    return fs


async def scan_api_supabase(client: SafeClient, ctx: ScanContext) -> list[Finding]:
    return await scan_supabase(client, ctx) + await scan_api_routes(client, ctx)
