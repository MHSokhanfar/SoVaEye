# SoVaEye v1.0.0 — Stage 10B Reverse Proxy & TLS Acceptance Report

**Product:** SoVaEye (`v1.0.0` untouched baseline + candidate `v1.0.1` `OPS-10B-01` patch)  
**Product Owner & Developer:** Mohammad Hossein Sokhanfar  
**Deployment Classification:** `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`  
**Nginx `1.22.1` + OpenSSL `3.0.22` Validation Status:** **PASS (with Finding `OPS-10B-01` fixed in candidate `v1.0.1`)**  
**Apache HTTP Server (`httpd` / `apache2`) Validation Status:** **`NOT TESTED`** *(Not installed in validation environment)*

---

## 1. Test Environment & Real Components Used

All live reverse-proxy tests were executed against an **untouched extraction of `release/sovaeye-1.0.0.tar.gz`** (`sha256: d0b2d6ee621d6a2a635ada90e22ab16b5f15facd6732d7dccb9c6f2fae8fe68c`) behind a real system **Nginx** daemon with real **OpenSSL** X.509 certificates:

- **Reverse Proxy:** `/usr/sbin/nginx` (`nginx/1.22.1`, built with `OpenSSL 3.0.22`)
- **TLS PKI:** Real OpenSSL 2048-bit Root CA + SAN-enabled leaf certificate (`DNS:sovaeye.pilot.local`)
- **TLS Listeners:** HTTPS on `127.0.0.1:8443` (`ssl http2`, `TLSv1.2 TLSv1.3`), HTTP redirect listener on `127.0.0.1:8080`, default catch-all invalid-`Host` server returning `444`
- **Upstream Application:** Untouched `sovaeye-1.0.0` (`NODE_ENV=production`, `APP_URL=https://sovaeye.pilot.local:8443`, `SOVAEYE_TRUST_PROXY=loopback` for proxied tests and `SOVAEYE_TRUST_PROXY=false` for direct-host spoofing tests)
- **WebSocket Scope:** Verified by code inspection and runtime network tracing that production SoVaEye uses zero runtime WebSockets (Vite HMR is disabled in production; all browser traffic is standard HTTPS REST JSON + static assets).

---

## 2. Live Nginx Validation Results (`PRX-01` – `PRX-08`)

| Test ID | Scenario | Target Build | Observed Evidence | Status |
| --- | --- | --- | --- | --- |
| `PRX-01` | Real TLS 1.2/1.3 handshake + legacy TLS 1.1 rejection | `v1.0.0` + Nginx `1.22.1` | `nginx -t` passed; `curl --cacert ca.crt https://sovaeye.pilot.local:8443/api/health` returned `HTTP/2 200` (`"version":"1.0.0"`); `curl --tls-max 1.1` was rejected (`TLS11_REJECTED=true`) | **PASS** |
| `PRX-02` | Plaintext HTTP to HTTPS permanent redirect | `v1.0.0` + Nginx `1.22.1` | `http://sovaeye.pilot.local:8080/api/health` returned `HTTP/1.1 301 Moved Permanently` with `Location: https://sovaeye.pilot.local:8443/api/health` | **PASS** |
| `PRX-03` | Hardened Nginx TLS proxy: Bootstrap, Login, `Secure` Cookie, CSRF, and Security Headers | `v1.0.0` + Nginx `1.22.1` (`SOVAEYE_TRUST_PROXY=loopback`) | Bootstrap returned `HTTP/2 201`; `Set-Cookie: sovaeye_session=...; Path=/; HttpOnly; Max-Age=28799; Secure; SameSite=None; Partitioned`; `server: nginx` (`server_tokens off`); `strict-transport-security: max-age=31536000; includeSubDomains`; `x-content-type-options: nosniff`; `referrer-policy: strict-origin-when-cross-origin`; `x-frame-options: DENY`; `content-security-policy: default-src 'none'; frame-ancestors 'none'` on API; `GET /api/auth/me` returned `200`; `POST /api/ops/backup` returned `403` without `X-CSRF-Token` and `201` with valid `X-CSRF-Token` | **PASS** |
| `PRX-04` | Invalid / Spoofed `Host` header rejection at Nginx edge | `v1.0.0` + Nginx `1.22.1` | Request with `Host: evil.attacker.test` hit Nginx default catch-all (`return 444`) and was dropped (`INVALID_HOST_BLOCKED=true`) | **PASS** |
| `PRX-05` | Request body size limit boundary (`> 2 MB`) | `v1.0.0` + Nginx `1.22.1` | Nginx (`client_max_body_size 2m`) rejected `> 2 MB` payload with `413`; direct Express `2mb` limit returned sanitized JSON `{"error":"Request payload exceeds the maximum allowed size.","code":"PAYLOAD_TOO_LARGE"}` | **PASS** |
| `PRX-06` | Direct-host spoofed forwarding headers (`SOVAEYE_TRUST_PROXY=false`) | Untouched `v1.0.0` vs Candidate `v1.0.1` | In `v1.0.0`, spoofed `X-Forwarded-For: 203.0.113.99` and `X-Forwarded-Host: evil.attacker.test` were correctly ignored (SQLite `iam_sessions.ip_address` recorded `127.0.0.1`), **HOWEVER** spoofed `X-Forwarded-Proto: https` over plain HTTP erroneously triggered `Strict-Transport-Security` (**Finding `OPS-10B-01`**). Verified fixed in candidate `v1.0.1` (`stage10b.deploymentOperations.test.ts`). | **FAIL in `v1.0.0` (`OPS-10B-01`) / PASS in candidate `v1.0.1`** |
| `PRX-07` | Misconfigured Nginx proxy omitting `X-Forwarded-Proto` & `X-Frame-Options` (`SOVAEYE_TRUST_PROXY=false`) | `v1.0.0` + Misconfigured Nginx | Confirmed failure mode: responses omitted both `Strict-Transport-Security` and `X-Frame-Options` (`MISCFG_NO_HSTS_OR_XFO`), proving the documented proxy header contract is mandatory | **PASS (Negative Verification)** |
| `PRX-08` | WebSocket / upgrade handling check | `v1.0.0` | Production mode uses zero WebSockets; no `Upgrade`/`Connection: upgrade` directives are required for runtime operation | **PASS** |
| `PRX-09` | Apache HTTP Server (`mod_proxy` + `mod_ssl`) | `v1.0.0` | `apache2` / `httpd` not installed in sandbox | **`NOT TESTED`** |

---

## 3. Detailed Security Finding: `OPS-10B-01`

### Description
In untouched `v1.0.0`:
- `src/ops/security/httpSecurityMiddleware.ts` (`isHttpsRequest`) and `src/iam/rbacMiddleware.ts` (`isSecureRequest`) read `req.headers['x-forwarded-proto']` without checking `isTrustProxyEnabled(env)`.
- While `X-Forwarded-For` and `X-Forwarded-Host` were properly gated behind `SOVAEYE_TRUST_PROXY` (Stage 9K `SEC-001`), an untrusted direct-host HTTP caller could inject `X-Forwarded-Proto: https` and force HSTS header emission on a plain HTTP response (or force `Secure` cookie flagging in non-production HTTP mode).

### Candidate `v1.0.1` Remediation (Verified)
- `isHttpsRequest(req, env)` in `src/ops/security/httpSecurityMiddleware.ts` now checks `if (!isTrustProxyEnabled(env)) return false;` before reading `x-forwarded-proto`.
- `isSecureRequest(req, env)` in `src/iam/rbacMiddleware.ts` now gates `x-forwarded-proto` behind `isTrustProxyEnabled(env)` while preserving `req.secure` and the fail-safe `NODE_ENV=production` `Secure` cookie default.
- Verified by live HTTP Express tests in `src/ops/stage10b.deploymentOperations.test.ts` (2/2 tests passing).

---

## 4. Verified Reference Nginx Configuration (Debian 12 + Nginx 1.22.1)

```nginx
server_tokens off;

# Catch-all default server rejects unrecognized Host headers
server {
    listen 443 ssl http2 default_server;
    ssl_certificate     /etc/nginx/ssl/sovaeye.crt;
    ssl_certificate_key /etc/nginx/ssl/sovaeye.key;
    ssl_protocols       TLSv1.2 TLSv1.3;
    return 444;
}

# Plaintext HTTP -> HTTPS permanent redirect
server {
    listen 80;
    server_name sovaeye.example.com;
    return 301 https://$host$request_uri;
}

# Verified TLS 1.2/1.3 reverse proxy boundary
server {
    listen 443 ssl http2;
    server_name sovaeye.example.com;

    ssl_certificate     /etc/nginx/ssl/sovaeye.crt;
    ssl_certificate_key /etc/nginx/ssl/sovaeye.key;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers on;
    ssl_session_cache   shared:SSL:10m;
    ssl_session_timeout 10m;

    client_max_body_size 2m;
    add_header X-Frame-Options "DENY" always;

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_read_timeout 90s;
        proxy_connect_timeout 10s;
    }
}
```

### Mandatory Matching SoVaEye Environment Variables
- `SOVAEYE_TRUST_PROXY=loopback` (or exact proxy hop count `1` / corporate proxy CIDR; never leave `true` on an internet-exposed host)
- `APP_URL=https://sovaeye.example.com`
- `NODE_ENV=production`
