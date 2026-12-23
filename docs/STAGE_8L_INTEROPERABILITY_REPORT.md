# Stage 8L — Real Vendor Interoperability & Validation Report

**Product Classification:** `Pilot-Ready` (Controlled Enterprise Pilot — NOT `Production-Ready`)  
**Scope:** Interoperability validation, failure/permission hardening, security regression testing, and supply-chain security audit across all 11 Base Infrastructure Adapters.

---

## 1. Preserved Platform Baseline

Stage 8L made zero unauthorized catalog expansions or renames:
- **Web & API Security Scanners:** **19 / 19** implemented and verified (preserved intact).
- **Enterprise Assessment Modules:** **60 / 60** cataloged modules (preserved intact).
- **Base Infrastructure Adapters:** **11 / 11** authoritative adapter IDs implemented and strictly read-only.

## 2. Separated Adapter Verification Counts

| Verification Dimension | Count | Details |
| --- | --- | --- |
| Implemented | **11 / 11** | All 11 adapters executable with real transport implementations |
| Unit-Tested | **11 / 11** | Full unit coverage across validators, parsers, redaction, and findings |
| Mock / Loopback Verified | **11 / 11** | **3** `loopback_verified` (`linux_host_audit`, `network_device_audit`, `identity_infra_audit`) + **8** `mock_verified` |
| Staging Verified | **0 / 11** | No external staging environment reachable from this build container |
| Real Vendor Verified | **0 / 11** | No live external customer or vendor appliances validated yet |

## 3. Real Local Loopback Protocol Server Validation

To narrow the verification gap beyond pure in-memory HTTP mocks without fabricating external vendor results, Stage 8L added real local loopback protocol server tests in `src/infrastructure/adapters/stage8l.interoperability.test.ts`:

1. **`linux_host_audit` over real loopback `ssh2.Server` (`127.0.0.1`)**:
   - Exercised live `ssh2.Client` handshake, constant-time SHA-256 host-key pinning, password authentication, allowlisted read-only command execution, finding generation (`LIN-BASE-SSH-ROOT-LOGIN`), and clean teardown.
   - Verified fail-closed rejection on wrong SHA-256 host key (`SSH_HOST_KEY_MISMATCH`) and invalid password (`AUTHENTICATION_FAILED`) with zero credential leakage.
2. **`network_device_audit` (`cisco_ios_xe`) over real loopback `ssh2.Server` (`127.0.0.1`)**:
   - Exercised allowlisted `show` commands only, evidence generation, and finding detection (`NET-BASE-PLAINTEXT-MGMT`) with strict host-key pinning.
3. **`identity_infra_audit` (`ldaps`) over real loopback `tls.createServer` (`127.0.0.1`)**:
   - Presented a freshly generated ephemeral self-signed X.509 certificate over real Node `node:tls`.
   - Verified `LdapsReadOnlyTransport` (`rejectUnauthorized: true`, `minVersion: TLSv1.2`) fails closed with `CONNECTION_FAILED` (`LDAPS TLS certificate verification failed.`) and zero secret leakage.

## 4. Defects Discovered & Fixed During Stage 8L Audit

1. **`https_rest_baseline` silent success on HTTP 401/403/429 during `collectEvidence()` (Fixed):**
   - Previously, `httpsRestBaselineAdapter.collectEvidence()` treated non-2xx responses (including `401`, `403`, and `429`) as completed collection.
   - Fixed to explicitly fail with `AUTHENTICATION_FAILED` (`401`), `INSUFFICIENT_PERMISSIONS` + `executionStatus: 'insufficient_evidence'` (`403`), `RATE_LIMITED` (`429`), and `UNEXPECTED_HTTP_STATUS` (other non-2xx). `validateConnection()` was also hardened with explicit HTTP `429` (`RATE_LIMITED`) and `403` (`insufficient_evidence`) handling.
2. **Unimplemented vendor examples in `PLATFORM_FAMILIES` catalog metadata (Fixed):**
   - Aligned `src/infrastructure/catalog.ts` `exampleProducts` strictly with implemented connectors (removed unimplemented claims such as `TrueNAS`, `Synology DSM`, `Wazuh`, and `containerd`).
3. **Coarse API/UI verification reporting (Fixed):**
   - Upgraded `AdapterVerificationStatus` (`verificationTier`, `loopbackIntegrationTested`, `stagingVerified`, `lastSuccessfulValidationAt`, `supportedVendorVersions`), `GET /api/infrastructure/adapters`, `InfrastructureView.tsx`, and `PlatformCatalogTab.tsx` to separate Implementation Status from Unit, Mock/Loopback, Staging, and Real Vendor Verification, with `lastSuccessfulValidationAt` derived strictly from real validated profiles (`null` / `"Never validated"` by default) and zero green "Verified" badges on externally unverified adapters.

## 5. Failure & Permission Matrix Verification (12 / 12 Modes Tested)

All 12 required failure and permission modes passed with sanitized error messages and zero secret or stack-trace leakage:

1. Invalid credentials (`401` HTTP, bad loopback SSH password, LDAP bind failure).
2. Expired credentials (`401` expired Bearer token + expired `InfrastructureAuthorization` rejected by `InfrastructureAdapterManager`).
3. Insufficient read-only permissions (`403` -> `INSUFFICIENT_PERMISSIONS` / `insufficient_evidence`, never false pass or false finding).
4. Untrusted TLS certificate (real loopback self-signed X.509 cert rejected by `LdapsReadOnlyTransport`, plus `verifyCertificates: false` rejected by `https_rest_baseline` and `WinRmHttpsReadOnlyTransport`).
5. Incorrect SSH host key (real loopback `ssh2.Server` -> `SSH_HOST_KEY_MISMATCH`).
6. Unsupported vendor/version (all 5 multi-vendor adapters -> `executionStatus: 'unsupported'`, `UNSUPPORTED_VENDOR`).
7. Unreachable target (DNS `ENOTFOUND` -> sanitized `CONNECTION_FAILED`).
8. Connection timeout (`REQUEST_TIMEOUT`).
9. API rate limiting (HTTP `429` with `Retry-After` -> `RATE_LIMITED`).
10. Malformed vendor response (invalid JSON on Kubernetes/vSphere; corrupted non-BER bytes on LDAPS).
11. Pagination failure (`paginateReadOnlyJson` mid-stream HTTP `500` on page 2 stops cleanly with `lastStatusCode: 500`).
12. Cancellation during collection (`AbortController.abort()` -> `ABORTED`) + guaranteed WinRM shell `Delete` cleanup on command failure.

## 6. Security Regression Verification

- **Zero Cross-Target Evidence Leakage:** Concurrent execution of `https_rest_baseline` against `alpha.stage8l.example` and `beta.stage8l.example` confirmed strict isolation of markers, `assetId`, secret redaction, and valid SHA-256 evidence digests.
- **Read-Only Policy Guards:** Verified runtime rejection of Kubernetes `/api/v1/secrets` & `/exec`, mutating SSH commands (`rm -rf`), mutating PowerShell cmdlets (`Set-NetFirewallProfile`), and forbidden LDAP credential attributes (`unicodePwd`).
- **Scope Enforcement:** Verified `InfrastructureAdapterManager` rejects target/authorization scope mismatches.

## 7. Release Classification Rationale

SoVaEye remains classified as **`Pilot-Ready`** (and **NOT `Production-Ready`**) because:
- All 11 adapters are operationally implemented, read-only enforced, secret-redacted, unit/mock/loopback verified, and backed by a 0-CVE locked dependency tree.
- However, **0 / 11** adapters have been externally verified against real staging or live customer vendor appliances, and 5 non-CVE dependency hygiene items (`DEP-HYGIENE-01..05`) remain queued for maintenance cleanup.
