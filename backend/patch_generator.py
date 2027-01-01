"""Context-aware, copy-paste remediation snippets for Next.js/Vercel + Supabase."""
from typing import Callable, Optional

from models import Finding, Remediation, ScanContext

CSP = "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"


def _hdr(key: str, value: str, summary: str) -> Remediation:
    return Remediation(
        summary=summary, file="next.config.js", language="javascript",
        before="// next.config.js: no headers() defined",
        after=("module.exports = {\n  async headers() {\n    return [{\n      source: \"/(.*)\",\n"
               f"      headers: [{{ key: \"{key}\", value: \"{value}\" }}],\n    }}];\n  }},\n}};"))


def _table(f: Finding, c: ScanContext) -> Remediation:
    t = f.location.rsplit("/", 1)[-1]
    return Remediation(
        summary=f"Enable RLS on {t} and scope SELECT to the row owner", file="supabase_rls_patch.sql", language="sql",
        before=f"-- public.{t}: RLS disabled or policy USING (true)",
        after=(f"ALTER TABLE public.{t} ENABLE ROW LEVEL SECURITY;\n"
               f"REVOKE ALL ON public.{t} FROM anon;\n"
               f"-- Adjust the ownership column (user_id) to your schema:\n"
               f"CREATE POLICY \"{t}_select_own\" ON public.{t}\n  FOR SELECT TO authenticated\n"
               f"  USING (auth.uid() = user_id);"))


def _cors(f, c) -> Remediation:
    return Remediation(
        summary="Allow-list origins instead of reflecting or using *", file="middleware.ts", language="typescript",
        before="res.headers.set('Access-Control-Allow-Origin', req.headers.get('origin') ?? '*')",
        after=("const ALLOWED = new Set(['https://app.example.com']); // your origins\n"
               "const origin = req.headers.get('origin') ?? '';\n"
               "if (ALLOWED.has(origin)) {\n  res.headers.set('Access-Control-Allow-Origin', origin);\n"
               "  res.headers.set('Vary', 'Origin');\n}"))


def _auth_guard(f, c) -> Remediation:
    return Remediation(
        summary=f"Require a session for {f.location}", file="middleware.ts", language="typescript",
        before="// no auth check on this route",
        after=("import { NextResponse, type NextRequest } from 'next/server';\n\n"
               "export function middleware(req: NextRequest) {\n"
               "  const hasSession = req.cookies.has('sb-access-token'); // swap for your verified-session check\n"
               "  if (!hasSession) {\n"
               "    return req.nextUrl.pathname.startsWith('/api')\n"
               "      ? NextResponse.json({ error: 'unauthorized' }, { status: 401 })\n"
               "      : NextResponse.redirect(new URL('/login', req.url));\n  }\n"
               "  return NextResponse.next();\n}\n\n"
               "export const config = { matcher: ['/api/admin/:path*', '/dashboard/:path*', '/admin/:path*'] };"))


R: dict[str, Callable[[Finding, ScanContext], Remediation]] = {
    "hdr.csp.missing": lambda f, c: _hdr("Content-Security-Policy", CSP, "Add a restrictive CSP (use nonces for inline scripts)"),
    "hdr.csp.weak": lambda f, c: _hdr("Content-Security-Policy", CSP, "Remove unsafe-inline/unsafe-eval; use nonces"),
    "hdr.hsts.missing": lambda f, c: _hdr("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload", "Enable HSTS"),
    "hdr.hsts.weak": lambda f, c: _hdr("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload", "Raise HSTS max-age"),
    "hdr.xfo.missing": lambda f, c: _hdr("X-Frame-Options", "DENY", "Block framing (also covered by CSP frame-ancestors)"),
    "hdr.xcto.missing": lambda f, c: _hdr("X-Content-Type-Options", "nosniff", "Disable MIME sniffing"),
    "hdr.referrer.missing": lambda f, c: _hdr("Referrer-Policy", "strict-origin-when-cross-origin", "Limit referrer leakage"),
    "hdr.server.version": lambda f, c: Remediation(
        summary="Hide technology banners", file="next.config.js", language="javascript",
        before="// poweredByHeader defaults to true", after="module.exports = { poweredByHeader: false };"),
    "tls.no_https": lambda f, c: Remediation(
        summary="Serve over HTTPS only (Vercel does this automatically)", file="vercel.json", language="json",
        before="", after='{ "redirects": [{ "source": "/(.*)", "has": [{ "type": "header", "key": "x-forwarded-proto", "value": "http" }], "destination": "https://YOUR_DOMAIN/$1", "permanent": true }] }'),
    "tls.http_no_redirect": lambda f, c: Remediation(
        summary="Redirect HTTP to HTTPS at the edge", file="vercel.json", language="json", before="",
        after='{ "redirects": [{ "source": "/(.*)", "has": [{ "type": "header", "key": "x-forwarded-proto", "value": "http" }], "destination": "https://YOUR_DOMAIN/$1", "permanent": true }] }'),
    "tls.legacy": lambda f, c: Remediation(summary="Disable TLS 1.0/1.1 at your CDN/proxy", file="TLS settings", before="", after="Minimum TLS version: 1.2 (prefer 1.3). On nginx: ssl_protocols TLSv1.2 TLSv1.3;"),
    "tls.cert.expiring": lambda f, c: Remediation(summary="Renew certificate / enable auto-renewal", file="TLS settings", before="", after="Use managed certificates (Vercel, Let's Encrypt with certbot timer)."),
    "disc.security_txt.missing": lambda f, c: Remediation(
        summary="Publish RFC 9116 security.txt", file="public/.well-known/security.txt", before="",
        after="Contact: mailto:security@YOUR_DOMAIN\nExpires: 2027-12-31T23:59:59Z\nPreferred-Languages: en\nCanonical: https://YOUR_DOMAIN/.well-known/security.txt"),
    "disc.security_txt.incomplete": lambda f, c: Remediation(
        summary="Add/refresh the Expires field", file="public/.well-known/security.txt", before="",
        after="Expires: 2027-12-31T23:59:59Z"),
    "cors.reflect_credentials": _cors, "cors.reflect_origin": _cors, "cors.wildcard": _cors,
    "cookie.flags": lambda f, c: Remediation(
        summary="Set HttpOnly, Secure and SameSite on cookies", file="route handler", language="typescript",
        before="res.cookies.set('session', value)",
        after="res.cookies.set('session', value, { httpOnly: true, secure: true, sameSite: 'lax', path: '/' })"),
    "exposed.git": lambda f, c: Remediation(
        summary="Stop deploying .git and block the path", file="vercel.json", language="json", before="",
        after='{ "routes": [{ "src": "/\\\\.git(/.*)?", "status": 404 }] }\n// Rotate any secret that was ever committed.'),
    "exposed.env": lambda f, c: Remediation(
        summary="Remove .env from the web root; rotate every exposed value", file=".vercelignore", before="",
        after=".env\n.env.*\n# Store secrets in Vercel Project Settings > Environment Variables, then rotate them."),
    "exposed.debug": lambda f, c: Remediation(
        summary=f"Remove or protect {f.location}", file="middleware.ts", language="typescript", before="",
        after="if (process.env.NODE_ENV === 'production' && req.nextUrl.pathname.includes('debug')) return new NextResponse(null, { status: 404 });"),
    "exposed.sourcemap": lambda f, c: Remediation(
        summary="Disable public production source maps", file="next.config.js", language="javascript",
        before="productionBrowserSourceMaps: true", after="module.exports = { productionBrowserSourceMaps: false };"),
    "bundle.secret.service_role": lambda f, c: Remediation(
        summary="Move service_role to server-only env, rotate it, never prefix with NEXT_PUBLIC_", file="Vercel env vars",
        before="NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=eyJ...",
        after="# 1. Supabase > Settings > API: rotate the JWT secret / service key\n"
              "# 2. Vercel: rename to SUPABASE_SERVICE_ROLE_KEY (no NEXT_PUBLIC_), scope to server only\n"
              "# 3. Use it only in route handlers / server actions; redeploy"),
    "bundle.secret.generic": lambda f, c: Remediation(
        summary="Revoke the key, move it server-side", file="Vercel env vars",
        before="NEXT_PUBLIC_<SECRET>=...", after="# Revoke at the provider, then store without NEXT_PUBLIC_ and call the provider from a server route."),
    "bundle.postmessage.no_origin": lambda f, c: Remediation(
        summary="Validate event.origin", file="client code", language="typescript",
        before="window.addEventListener('message', (e) => handle(e.data));",
        after="window.addEventListener('message', (e) => {\n  if (e.origin !== 'https://trusted.example.com') return;\n  handle(e.data);\n});"),
    "bundle.redirect.open": lambda f, c: Remediation(
        summary="Allow-list redirect targets", file="client code", language="typescript",
        before="location.href = params.get('next')",
        after="const next = params.get('next') ?? '/';\nlocation.href = next.startsWith('/') && !next.startsWith('//') ? next : '/';"),
    "bundle.internal_url": lambda f, c: Remediation(
        summary="Move environment-specific URLs to server config", file="Vercel env vars", before="", after="Remove staging/admin hostnames from client code; reference them server-side only."),
    "bundle.ssr.data_leak": _auth_guard, "bundle.ssr.no_server_redirect": _auth_guard,
    "api.unauth.access": _auth_guard,
    "api.supabase.table_readable": _table,
    "api.supabase.rpc_exposed": lambda f, c: Remediation(
        summary="Revoke default EXECUTE on functions", file="supabase_rls_patch.sql", language="sql", before="",
        after="REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA public FROM anon;\nALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE EXECUTE ON FUNCTIONS FROM anon;"),
    "api.storage.public_bucket": lambda f, c: Remediation(
        summary="Make buckets private unless assets are truly public", file="supabase_rls_patch.sql", language="sql", before="",
        after="UPDATE storage.buckets SET public = false WHERE name = '<bucket>';\n"
              "CREATE POLICY \"owner read\" ON storage.objects FOR SELECT TO authenticated\n  USING (bucket_id = '<bucket>' AND owner = auth.uid());"),
    "api.error_leak": lambda f, c: Remediation(
        summary="Return generic errors; log details server-side", file="route handler", language="typescript",
        before="return new Response(err.stack, { status: 500 })",
        after="console.error(err);\nreturn Response.json({ error: 'internal_error' }, { status: 500 });"),
}


def attach_remediations(findings: list[Finding], ctx: ScanContext) -> None:
    for f in findings:
        fn: Optional[Callable] = R.get(f.rule_id)
        if fn:
            f.remediation = fn(f, ctx)
