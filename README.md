# KavachScan

**Pre-click risk triage for Indian UPI QR scams, phishing links, and malicious Android APKs.**

[![Live Demo](https://img.shields.io/badge/Live_Demo-Vercel-000000?logo=vercel&logoColor=white)](https://kavachscan.vercel.app)
[![API Health](https://img.shields.io/badge/API_Health-Render-46E3B7?logo=render&logoColor=000000)](https://kavachscan-api.onrender.com/api/health)
[![React](https://img.shields.io/badge/Frontend-React_%2B_Vite-61DAFB?logo=react&logoColor=000000)](https://react.dev)
[![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

- **Live Demo:** https://kavachscan.vercel.app
- **Live API Health:** https://kavachscan-api.onrender.com/api/health
- **Tech Stack:** React (Vite), FastAPI, SQLite / Browser `localStorage`, Docker, Vercel, Render

> **Cold-Start Tip:** The Render free-tier API sleeps after inactivity (~30–50s initial wake-up). Click **Demo Replay Mode** in the app for an instant 0ms walkthrough of all 6 Indian scam presets while the API wakes.

---

## What KavachScan Detects

Every scanner returns a unified JSON report: `{ risk_score (0–100), verdict, category, extracted_data, flags }` with verdict thresholds `SAFE` (`0–29`), `SUSPICIOUS` (`30–64`), and `DANGER` (`65–100`).

| Scanner | Endpoint | Signals Inspected |
| :--- | :--- | :--- |
| **UPI QR & Intent Forensics** | `POST /api/scan/upi` | Client-side QR decode (`html5-qrcode` webcam + `jsqr` image canvas), `pa`/`pn`/`am`/`mc` extraction, brand impersonation in payee name/VPA, and pre-filled `am` payment traps. |
| **URL Redirect, Phishing & SSRF Inspector** | `POST /api/scan/url` | Redirect chain tracing (up to 10 hops, 3s timeout, no JS execution), `tldextract` root domain + `rapidfuzz` top-30 Indian brand typosquatting, suspicious TLDs, APK/EXE `Content-Type` download traps, HTML password/OTP forms, and WHOIS age lookup (3s timeout with graceful fallback). |
| **Android APK Static Analysis** | `POST /api/scan/apk` | Zero-extraction `AndroidManifest.xml` inspection (`zipfile` + `pyaxmlparser`), high-risk permissions (`BIND_ACCESSIBILITY_SERVICE`, `READ_SMS`, `RECEIVE_SMS`, `REQUEST_INSTALL_PACKAGES`, `SYSTEM_ALERT_WINDOW`, `READ_CONTACTS`), package-ID spoof checks, SHA-256 hashing, and root-level `classes*.dex` (up to 10 files / 100 MB) regex scans for `api.telegram.org`, Discord webhooks, and embedded HTTP URLs. |

---

## Architecture & Dual-Mode Design

```mermaid
flowchart LR
    U["User Browser"] --> FE["Frontend (Vercel: React + Vite)"]
    FE -->|"HTTPS REST"| API["FastAPI Backend (Render Docker)"]
    FE -->|"Offline Fallback"| DEMO["Demo Replay Mode (6 Presets)"]
    API -->|"STATELESS_MODE=false"| SQLITE["Local SQLite (kavachscan.db)"]
    FE -->|"STATELESS_MODE=true"| LS["Browser localStorage (No Server DB)"]
```

- **Local Stateful Mode (`STATELESS_MODE=false`):** Persists scan history in local SQLite (`backend/kavachscan.db`) served via `GET /api/history` and `GET /api/history/{scan_id}`.
- **Cloud Stateless Mode (`STATELESS_MODE=true`):** Disables server-side SQLite writes and returns `X-Kavach-Stateless: true`, shifting history storage to the visitor's browser `localStorage`.
- **Offline Demo Replay:** Loads 6 precomputed Indian scam and safe presets (`GET /api/demo/presets` or bundled client fallback) so reviewers can test every verdict path immediately even during free-tier cold starts.

---

## Security Hardening Built-In

- **SSRF & Redirect Protection:** Blocks private, loopback, and metadata IP targets before outbound fetches and caps redirect tracing at `MAX_REDIRECT_HOPS = 10` with a `3.0s` per-request timeout.
- **ZIP-Bomb & Streaming Upload Limits:** Enforces chunked streaming upload caps (`MAX_APK_UPLOAD_BYTES`, configurable via `MAX_APK_UPLOAD_MB`, default `50 MB` local) plus archive expansion caps (`150 MB` total uncompressed, `5 MB` manifest, `50 MB` DEX, `30 MB` resources).
- **Guaranteed Temp File Cleanup:** Stores uploaded APKs briefly inside `backend/temp_uploads` and removes them inside `try/finally` blocks after inspection.
- **Proxy-Aware Sliding-Window Rate Limiter:** Limits `POST /api/scan/*` requests per client IP (`RATE_LIMIT_PER_MIN`, returning `429` with `Retry-After`). When `TRUST_PROXY_HEADERS=true`, uses the **rightmost** `X-Forwarded-For` IP appended by the reverse proxy to prevent header spoofing.
- **CORS Origin Allowlisting:** Restricts allowed origins via `CORS_ORIGINS` (`GET`/`POST` methods only) and exposes `X-Kavach-Stateless` and `Retry-After` headers.
- **Zero-Auth Stateless Cloud Mode:** No user accounts, cookies, or PII databases in production (`STATELESS_MODE=true`).

---

## Local Development Setup

```bash
git clone https://github.com/piyushgupta122006-design/KavachScan.git
cd KavachScan
```

### Backend (FastAPI)

**Windows (PowerShell):**
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload
```

**macOS / Linux (Bash):**
```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

### Frontend (React + Vite)

Copy `frontend/.env.example` to `frontend/.env` if you need to point at a non-default backend URL (`VITE_API_BASE=http://localhost:8000` by default).

```bash
cd frontend
npm install
npm run dev
```

The frontend runs at `http://localhost:5173` and the API at `http://localhost:8000`.

---

## Cloud Deployment Env Variables

| Variable | Side | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `STATELESS_MODE` | Backend | `false` | Disables SQLite persistence on cloud hosts; shifts history to browser `localStorage`. |
| `MAX_APK_UPLOAD_MB` | Backend | `50` | Maximum allowed APK upload size in MB for `POST /api/scan/apk`. |
| `TRUST_PROXY_HEADERS` | Backend | `false` | Set `true` behind Render/reverse proxies to read the rightmost `X-Forwarded-For` hop. |
| `RATE_LIMIT_PER_MIN` | Backend | `20` | Sliding-window limit for `POST /api/scan/*` requests per client IP per minute. |
| `CORS_ORIGINS` | Backend | `http://localhost:5173,http://127.0.0.1:5173` | Comma-separated allowlist of permitted frontend origins. |
| `VITE_API_BASE` | Frontend | `http://localhost:8000` | Base URL for the FastAPI backend (see `frontend/.env.example`). |

---

## Verification & Tests

Run the backend unit test suite (`44/44` passing tests):

**Windows (PowerShell):**
```powershell
cd backend
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

**macOS / Linux (Bash):**
```bash
cd backend
./.venv/bin/python -m unittest discover -s tests -v
```

Verify the frontend production build:

```bash
cd frontend
npm run build
```

---

## Known Limitations

- **DNS-Rebinding TOCTOU:** Outbound URL fetches validate resolved IPs before `httpx` connects, without raw IP-pinning URL rewrites (kept simple for IPv4-only cloud containers), leaving a narrow DNS-rebinding TOCTOU window.
- **Single-Worker Rate Limiter:** `RATE_LIMIT_PER_MIN` uses in-memory sliding-window state per process; multi-worker deployments do not share counters.
- **Heuristic Static-Only APK Analysis:** Inspection reads `AndroidManifest.xml` and root `classes*.dex` strings without executing code, unpacking encrypted payloads, or verifying APK signatures.
- **Render Free-Tier Cold Starts:** The hosted cloud API sleeps after inactivity (~30–50s wake-up); use **Demo Replay Mode** for instant offline walkthroughs during warm-up.

---

## Disclaimer

KavachScan is a **heuristic pre-click risk triage tool** built for educational and defensive awareness purposes. It is not a replacement for endpoint antivirus software, full dynamic sandboxing, or official bank/NPCI verification. Always verify payment recipients and downloads directly with the issuing institution.
