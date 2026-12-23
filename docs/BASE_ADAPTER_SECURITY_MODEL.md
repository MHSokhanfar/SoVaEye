# SoVaEye — Base Infrastructure Adapter Security Model (Stage 8K)

## 1. Core Security Invariants

Every Base Infrastructure Adapter operates under a **fail-closed, read-only, secret-minimized** security model enforced at multiple independent layers:

1. **Read-Only Operation Enforcement**:
   - `ALLOWED_READONLY_OPERATIONS` (`src/infrastructure/authorization.ts`) restricts execution strictly to: `validate_connection`, `identify_platform`, `collect_readonly_metadata`, `collect_readonly_config`, and `ingest_offline_snapshot`.
   - Any mutating operation (`modify_config`, `execute_remediation`, etc.) is rejected by `isMutatingOrForbiddenOperation()` and returns `HTTP 403 READ_ONLY_VIOLATION` on API routes.
   - HTTP methods in `HttpsRestTransport` are restricted to `GET`, `HEAD`, and strictly allowlisted authentication/SOAP `POST` paths plus session-cleanup-only `DELETE` (`/api/session`, `/api/v1/session`, `/rest/com/vmware/cis/session`). Arbitrary `PUT`, `PATCH`, or resource `DELETE` requests are blocked at the transport layer.

2. **SSRF Protection, DNS Pinning & Target Scope Isolation**:
   - All live transports (`HttpsRestTransport`, `SshReadOnlyTransport`, `WinRmHttpsReadOnlyTransport`, `LdapsReadOnlyTransport`) resolve target hostnames through `resolveAndValidateTarget()` in `src/network/safeHttpClient.ts`.
   - Private RFC 1918, loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`), cloud metadata (`169.254.169.254`), and CGNAT IP ranges are blocked by default against DNS rebinding and SSRF.
   - Each connection profile locks `authorizationScope` to the target host, and every validation/collection request requires an explicit, unexpired, read-only `InfrastructureAuthorization` object matching the profile's target scope, platform family, connection method, and operation.

3. **Transport-Specific Hardening**:
   - **HTTPS / REST (`httpsRestTransport.ts`)**: Strict TLS certificate validation (`verifyServerCertificate: true`), IP-pinned connection, redirect disabled for non-GET calls, response body cap (`<= 256 KB` / `<= 64 KB` request body), bounded pagination (`maxPages`), and per-request timeouts + `AbortSignal` propagation.
   - **SSH-2 (`sshTransport.ts`)**: Backed by `ssh2` (`^1.17.0`). Enforces mandatory **SHA-256 host-key pinning** (`SHA256:<base64>`) verified via constant-time `crypto.timingSafeEqual()`. Unknown host keys (`allowUnknownHostKeys: false`) are **never** auto-trusted. Executes **only** frozen allowlisted command IDs (`LINUX_READONLY_COMMANDS`, `NETWORK_SSH_ALLOWLIST`) plus a defense-in-depth shell denylist blocking mutating utilities (`rm`, `chmod`, `chown`, `passwd` command invocation while permitting read-only `/etc/passwd` paths, `systemctl start/stop`, `configure terminal`, etc.), output redirection (`>`/`>>` while permitting `2>/dev/null`), backticks, and `$()` subshells.
   - **WinRM (`winrmTransport.ts`)**: Strictly **HTTPS port 5986** with verified server certificates; plaintext HTTP port 5985 and disabled TLS verification are unconditionally rejected. Runs WS-Man SOAP 1.2 `Identify` and `Create` → `Command` → `Receive` → `Delete` shell lifecycle, guaranteeing shell `Delete` cleanup in `finally` even when a command fails. Executes only frozen predefined read-only PowerShell scripts (`WINDOWS_READONLY_SCRIPTS`, `AD_WINRM_READONLY_SCRIPTS`).
   - **LDAPS (`ldapsTransport.ts`)**: Pure Node `node:tls` **TLS-only port 636** RFC 4511 BER client. Plaintext LDAP port 389 and disabled certificate verification are rejected. Enforces a runtime forbidden-attribute denylist blocking `unicodePwd`, `userPassword`, `ntPwdHistory`, `lmPwdHistory`, `dBCSPwd`, `supplementalCredentials`, and `ms-Mcs-AdmPwd`, caps `sizeLimit` and `timeLimitSec`, and always sends LDAP `UnbindRequest` in `finally`.
   - **Kubernetes (`containerOrchestrationAdapter.ts`)**: Enforces a runtime path guard (`isForbiddenK8sPath()`) blocking `/secrets`, `/exec`, `/attach`, `/portforward`, `/proxy`, and `/log` even if misconfigured.

4. **Credential Handling & Secret Scrubbing**:
   - Secrets are stored server-side only (`CredentialManager` ephemeral memory or `process.env` references) and are **never** serialized in profile API responses, evidence payloads, findings, audit events, or browser storage.
   - All 9 credential categories (`api_token`, `api_key`, `ssh_private_key`, `ssh_password`, `windows_username_password`, `windows_integrated`, `cloud_api_key`, `oauth_client_credentials`, `certificate_reference`, `ldap_bind_dn`, plus `none`) are validated server-side.
   - Every evidence record and finding passes through `redactSecretsInObject()` / `redactSecretString()` with dynamic scrubbing of the active credential's raw secret and transient session tokens (e.g., vSphere session IDs, OAuth2 access tokens).

5. **Operator Authentication, Cancellation & Audit Logging**:
   - All mutating/executing infrastructure endpoints (`/api/infrastructure/profiles*`, `/api/infrastructure/credentials*`, `/api/infrastructure/connections/validate`, `/api/infrastructure/connections/collect`, `/api/infrastructure/connections/collect/:runId/cancel`) require an authenticated operator Bearer session (`OperatorAuthService`, salted `scrypt` passcode hash + sliding-window lockout).
   - Unauthenticated requests receive `HTTP 401`.
   - Every collection start, completion, failure, and cancellation writes a secret-redacted event to the persistent SQLite audit log (`src/ops/auditLog.ts`).

---

## 2. Dependency Security Notes

- **Added runtime dependency**: `ssh2` (`^1.17.0`) and `@types/ssh2` (`^1.15.6`) for native SSH-2 transport without shelling out to external OS binaries (`ssh` / `sshpass`).
- **Zero other third-party protocol dependencies added**: WinRM WS-Man SOAP 1.2, LDAPS RFC 4511 BER/TLS, AWS SigV4 (`node:crypto`), and OAuth2 client-credentials exchange are implemented directly on Node.js built-ins (`node:crypto`, `node:tls`, `safeHttpClient.ts`).
- **Lockfile / `npm audit` note**: This workspace does not commit a `package-lock.json` (`npm audit --omit=dev` returned `ENOLOCK`). Before customer pilot deployment, operators should generate a lockfile (`npm i --package-lock-only`) and run `npm audit --omit=dev` as part of release CI to verify zero unresolved high/critical advisories across `ssh2` and transitive dependencies.
