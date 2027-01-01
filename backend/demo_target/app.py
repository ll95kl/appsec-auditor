"""Intentionally misconfigured LOCAL demo target. Fake data only. Binds to 127.0.0.1:8808."""
import base64
import json

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def _jwt(payload: dict) -> str:
    b = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    return f"{b({'alg': 'HS256', 'typ': 'JWT'})}.{b(payload)}.ZGVtby1mYWtlLXNpZ25hdHVyZS1ub3QtcmVhbA"


SERVICE = _jwt({"iss": "supabase-demo", "role": "service_role", "note": "FAKE DEMO KEY"})
ANON = _jwt({"iss": "supabase-demo", "role": "anon", "note": "FAKE DEMO KEY"})

BAD_HEADERS = {
    "Server": "nginx/1.14.0", "X-Powered-By": "Express 4.16.0",
    "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'",
    "Set-Cookie": "session=demo123; Path=/",
}

HOME = """<!doctype html><html><head><title>Demo Shop</title></head><body><h1>Demo Shop</h1>
<script id="__NEXT_DATA__" type="application/json">{"props":{"pageProps":{}},"page":"/"}</script>
<script src="/_next/static/chunks/app.js"></script></body></html>"""

JS = """var cfg={NEXT_PUBLIC_SUPABASE_URL:"http://127.0.0.1:8808/supabase",NEXT_PUBLIC_SUPABASE_ANON_KEY:"__ANON__",SUPABASE_SERVICE_ROLE_KEY:"__SERVICE__"};
window.addEventListener("message",function(e){document.title=e.data.title});
function go(){window.location.href=new URLSearchParams(location.search).get("next")}
var admin="https://admin-staging.example-corp.test/panel";
fetch("/api/admin/users");fetch("/api/orders");fetch("/api/logout");
//# sourceMappingURL=app.js.map""".replace("__ANON__", ANON).replace("__SERVICE__", SERVICE)

ROWS = {
    "profiles": [{"id": "00000000-0000-0000-0000-000000000001", "email": "fake.user@example.test", "full_name": "Demo User"}],
    "payments": [{"id": 1, "customer_email": "fake@example.test", "amount_cents": 4200}],
    "public_posts": [{"id": 1, "title": "Hello", "body": "Public post"}],
}


@app.get("/")
def home():
    return HTMLResponse(HOME, headers=BAD_HEADERS)


@app.options("/")
def cors(request: Request):
    return Response(status_code=204, headers={"Access-Control-Allow-Origin": request.headers.get("origin", "*"),
                                              "Access-Control-Allow-Credentials": "true"})


@app.get("/_next/static/chunks/app.js")
def chunk():
    return Response(JS, media_type="application/javascript")


@app.get("/_next/static/chunks/app.js.map")
def smap():
    return JSONResponse({"version": 3, "sources": ["app.tsx"], "mappings": ""})


@app.get("/.env")
def env():
    return PlainTextResponse("DEMO_DB_URL=postgres://fake:fake@localhost/demo\nDEMO_SECRET=not-real\n")


@app.get("/.git/HEAD")
def git():
    return PlainTextResponse("ref: refs/heads/main\n")


@app.get("/dashboard")
def dashboard():
    data = {"props": {"pageProps": {"user": {"email": "demo@example.test", "role": "admin"}}}}
    return HTMLResponse(f'<html><script id="__NEXT_DATA__" type="application/json">{json.dumps(data)}</script></html>')


@app.get("/api/admin/users")
def admin_users():
    return JSONResponse([{"id": 1, "name": "Fake Admin"}])


@app.get("/api/orders")
def orders():
    return PlainTextResponse("Error: connection refused\n    at Object.query (/home/app/node_modules/pg/lib/client.js:12:5)",
                             status_code=500)


@app.get("/api/debug")
def debug():
    return JSONResponse({"env": "staging", "build": "demo"})


@app.get("/supabase/rest/v1/")
def openapi():
    paths = {f"/{t}": {"get": {}} for t in ROWS}
    paths["/rpc/get_stats"] = {"post": {}}
    return JSONResponse({"swagger": "2.0", "paths": paths})


@app.get("/supabase/rest/v1/{table}")
def table(table: str, request: Request):
    if request.headers.get("apikey") != ANON or table not in ROWS:
        return JSONResponse({"message": "forbidden"}, status_code=401)
    return JSONResponse(ROWS[table][:1])


@app.get("/supabase/storage/v1/bucket")
def buckets():
    return JSONResponse([{"id": "avatars", "name": "avatars", "public": True},
                         {"id": "invoices", "name": "invoices", "public": False}])


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8808, server_header=False)
