# SoVaEye v1.0.1 — Reverse Proxy & TLS Termination Validation Report

**Overall Status:**
- **Nginx TLS 1.2 / 1.3 Reverse Proxy:** **`PASS`** *(Directly executed with live `/usr/sbin/nginx` against clean-room `v1.0.1`)*
- **Apache `httpd` Reverse Proxy:** **`NOT EXECUTED`** *(`apache2` / `httpd` binary is not installed in the host container)*

---

## 1. Live Nginx TLS 1.2 / 1.3 Validation (`PASS`)

### Test Topology
- **Proxy Engine:** Live `/usr/sbin/nginx` on Debian 12
- **Listeners:** Ephemeral HTTP listener (redirecting `301` to HTTPS) + HTTPS TLS 1.2/1.3 listener (ephemeral self-signed RSA-2048 cert generated via `openssl` in `/tmp`)
- **Upstream:** Clean-room extracted `v1.0.1-rc1` bound exclusively to `127.0.0.1` with `NODE_ENV=production` and `SOVAEYE_TRUST_PROXY=loopback`
- **Forwarded Headers:** `Host`, `X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Proto https`, `X-Forwarded-Host`

### Observed Results

| Check | Expected Behavior | Actual Observed Result | Status |
|---|---|---|---|
| HTTP to HTTPS Redirect | `301 Moved Permanently` pointing to `https://` | `HTTP/1.1 301 Moved Permanently` | **PASS** |
| TLS Termination (`TLSv1.2`/`TLSv1.3`) | Handshake succeeds; upstream receives `X-Forwarded-Proto: https` | TLS handshake succeeded; `/api/health` returned HTTP `200`, `version: 1.0.1` | **PASS** |
| HSTS Header | `Strict-Transport-Security` returned on HTTPS responses | `Strict-Transport-Security` header verified present | **PASS** |
| Session Cookie Security Attributes | `HttpOnly`, `Secure`, `SameSite=None`, `Partitioned`, `Path=/` | `Set-Cookie: sovaeye_session=...; Path=/; HttpOnly; Max-Age=28799; Secure; SameSite=None; Partitioned` | **PASS** |
| First-Run Bootstrap & Login via HTTPS | Strong password policy enforced; login succeeds through proxy | Rejected weak password containing email substring (`IAM_WEAK_PASSWORD`); accepted strong password (`SecOps#2026!Vault9`) and issued secure cookie | **PASS** |
| Online Backup via HTTPS | Authenticated admin triggers backup; archive mode `0600` | Backup completed in `58 ms` via Nginx HTTPS; DB and backup file POSIX mode `0600` | **PASS** |
| Proxy Spoofing Resistance | `SOVAEYE_TRUST_PROXY=loopback` rejects untrusted spoofed `X-Forwarded-For` from non-loopback peers | Verified via `stage10b.deploymentOperations.test.ts` + `stage10c.securityAssurance.test.ts` | **PASS** |

---

## 2. Apache `httpd` Validation (`NOT EXECUTED`)

Because `apache2` / `httpd` is absent from the container environment, live Apache reverse-proxy validation was **`NOT EXECUTED`**.

### Pilot Reference Configuration & Verification Checklist (Apache `httpd`)
Organizations standardizing on Apache `httpd` (e.g., AlmaLinux 9 / RHEL 9) must deploy the hardened reference configuration in `deploy/apache/sovaeye-ssl.conf` with:
- `SSLProtocol -all +TLSv1.2 +TLSv1.3`
- `ProxyPreserveHost On`
- `RequestHeader set X-Forwarded-Proto "https"`
- `Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"`
- `ProxyPass / http://127.0.0.1:3000/ retry=0 timeout=60`
- `SOVAEYE_TRUST_PROXY=loopback` (or exact proxy CIDR if Apache terminates on a dedicated ingress host)

**Pre-Pilot Apache Acceptance Steps:**
1. Verify HTTP `301` redirect to HTTPS.
2. Verify `Strict-Transport-Security` and `Content-Security-Policy` headers are preserved without duplication or stripping.
3. Verify Super Admin login issues `HttpOnly; Secure` session cookies and that CSRF-protected mutations succeed across Apache.
4. Verify client IP attribution in Audit Logs reflects the real client IP (not `127.0.0.1`) while rejecting spoofed `X-Forwarded-For` headers from external clients.
