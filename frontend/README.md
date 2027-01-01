# Posture Auditor Workbench (Stage 3)

Next.js 14 (App Router) + TypeScript + Tailwind. Talks to the FastAPI backend only through `lib/api.ts`.

## Run
    cp .env.example .env.local        # set NEXT_PUBLIC_API_URL if the API is not on :8000
    npm install
    npm run dev                        # http://localhost:3000

Backend (separate terminal): `cd ../backend && uvicorn main:app --port 8000`
Other frontend origins: `export APPSEC_CORS_ORIGINS="https://app.example.com,http://localhost:3000"`

## Layout
| Path | Role |
|---|---|
| `lib/api.ts` | Typed client for every endpoint |
| `lib/history.ts` | Score deltas for run history, download helper |
| `components/ScanLauncher.tsx` | Quick / Full / Demo picker, acknowledgment checkbox, auto-polling verification |
| `components/VerificationPanel.tsx` | DNS TXT + well-known token instructions |
| `components/RunHistory.tsx`, `DiffView.tsx` | Run list with +/- deltas; New / Resolved / Severity-changed view |

All features are unlocked; there is no plan or entitlement layer.
