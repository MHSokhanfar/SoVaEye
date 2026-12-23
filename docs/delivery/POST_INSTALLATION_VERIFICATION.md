# SoVaEye v1.0.0 — Post-Installation Verification Procedure

Execute this validation sequence immediately after installation and record the observed outputs for customer handover sign-off.

---

## 1. Service & Health Endpoint Verification

```bash
# Confirm systemd service is active
sudo systemctl is-active sovaeye

# Confirm liveness endpoint returns 200 OK
curl -fsS https://<your-sovaeye-host>/api/health

# Confirm security headers are preserved through the reverse proxy
curl -fsSI https://<your-sovaeye-host>/ | grep -iE 'content-security-policy|x-frame-options|x-content-type-options|referrer-policy|strict-transport-security'
```

Expected:
- HTTP `200 OK` from `/api/health`
- `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy` present
- Unauthenticated request to `/api/assessments` returns `401 Unauthorized` (fail-closed RBAC verified)

---

## 2. Authentication & Session Verification

1. Sign in at `https://<your-sovaeye-host>/` as the initial **Super Admin**.
2. Inspect browser DevTools → Application → Cookies and verify:
   - Session cookie is marked `HttpOnly`, `Secure`, `SameSite=Lax`.
   - `localStorage` and `sessionStorage` contain **zero** credentials, passwords, or session tokens.
3. Verify sign-out invalidates the active session immediately.

---

## 3. Administrative Readiness & Self-Health Verification

Sign back in as Super Admin and verify each control plane view:

1. **Administration → Installation & Config:**
   - First-Run Setup: `Complete`
   - SecretVault: `Ready` (master key configured; zero plaintext key values displayed)
   - SQLite WAL Mode: `WAL`
   - Zero blocking installation errors
2. **Administration → System Health → Overview:**
   - Click **Run Full Health Check**.
   - Confirm database, filesystem, worker heartbeat, and runtime checks complete without critical errors.
3. **Administration → System Health → Security Posture:**
   - Confirm classification reads `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`.
   - Confirm active runtime security controls report `PASS`.
4. **Administration → System Operations → Performance & Capacity:**
   - Confirm API latency, event-loop lag, RSS/heap memory, and SQLite WAL transaction counters populate cleanly.
5. **Administration → Audit & Governance:**
   - Run audit chain integrity verification and confirm zero chain breaks.

---

## 4. Offline Simulation & Report Export Smoke Test

1. Open **Simulation Lab** and execute one strictly offline synthetic-fixture assessment.
2. Confirm findings appear in **Findings** marked with origin `simulation`.
3. Open **Reports** and export a PDF or JSON report to verify report generation and download functionality.
4. Confirm **Overview** still reports `0/11` real external vendor verified (Simulation Lab never mutates vendor verification counters).
