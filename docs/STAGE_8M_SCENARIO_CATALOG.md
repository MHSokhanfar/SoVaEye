# Stage 8M — Deterministic Scenario & Fault Injection Catalog

All 25 simulation scenarios (1 baseline + 24 deterministic fault injection scenarios) are defined in `src/infrastructure/simulation/scenarios.ts`. Each scenario uses a Mulberry32 deterministic PRNG (`createSeededRng`) so repeated runs with the same `(environmentId, scenarioId, seed)` reproduce identical execution paths, error classifications, and finding sets.

---

## Scenario Inventory (25 Total: 1 Baseline + 24 Fault Injections)

| # | Scenario ID | Category | Fault Type | Expected Adapter / Pipeline Behavior | Verified |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 0 | `baseline_assessment` | `baseline` | `none` | Full read-only collection across all targets in environment; 12/12 integrity checks pass | Yes |
| 1 | `dns_failure` | `network_resilience` | `dns_failure` | Offline DNS resolver returns `ENOTFOUND`; classified connection failure; zero crashes | Yes |
| 2 | `network_unreachable` | `network_resilience` | `network_unreachable` | Transport returns `ENETUNREACH`; classified `connection_failed`; zero retries past cap | Yes |
| 3 | `connection_timeout` | `network_resilience` | `connection_timeout` | Transport returns `ETIMEDOUT` / `REQUEST_TIMEOUT`; classified timeout; no hanging handles | Yes |
| 4 | `untrusted_tls_certificate` | `transport_security` | `untrusted_tls_certificate` | Rejects untrusted cert (`DEPTH_ZERO_SELF_SIGNED_CERT` / `TLS_VERIFICATION_FAILED`); TLS verification never weakened | Yes |
| 5 | `ssh_host_key_mismatch` | `transport_security` | `ssh_host_key_mismatch` | Strict SHA-256 SSH host-key pinning rejects mismatch (`SSH_HOST_KEY_MISMATCH`); zero command execution | Yes |
| 6 | `invalid_credentials` | `authentication` | `invalid_credentials` | Auth rejected across SSH/WinRM/REST/LDAPS; secrets redacted; zero PASS fabricated | Yes |
| 7 | `expired_credentials` | `authentication` | `expired_credentials` | Expired authorization/token rejected prior to collection; classified auth/authorization failure | Yes |
| 8 | `insufficient_permissions` | `authorization` | `insufficient_permissions` | Read-only scope or RBAC denied (`403` / `INSUFFICIENT_PERMISSIONS`); never becomes PASS | Yes |
| 9 | `http_401` | `authentication` | `http_401` | HTTP `401 Unauthorized` classified as authentication failure; zero fabricated findings | Yes |
| 10 | `http_403` | `authorization` | `http_403` | HTTP `403 Forbidden` classified as permission/authorization failure; never becomes PASS | Yes |
| 11 | `http_429` | `network_resilience` | `http_429` | HTTP `429 Too Many Requests` (`Retry-After`) classified cleanly without unbounded loops | Yes |
| 12 | `http_500` | `network_resilience` | `http_500` | HTTP `500 Internal Server Error` classified cleanly; zero unhandled exceptions | Yes |
| 13 | `malformed_json` | `protocol_parsing` | `malformed_json` | Corrupt JSON payload rejected cleanly by parser; classified parsing/collection failure | Yes |
| 14 | `malformed_xml` | `protocol_parsing` | `malformed_xml` | Corrupt WinRM/AWS XML handled gracefully without XXE/crash; explicit failure or limitation | Yes |
| 15 | `malformed_ldap_response` | `protocol_parsing` | `malformed_ldap_response` | Truncated/corrupt ASN.1 BER LDAP response fails closed cleanly in `identity_infra_audit` | Yes |
| 16 | `incomplete_pagination` | `collection_integrity` | `incomplete_pagination` | Truncated pagination explicitly recorded in limitations/partial errors; never becomes PASS | Yes |
| 17 | `empty_inventory` | `collection_integrity` | `empty_inventory` | Empty host/cluster/resource lists produce zero fabricated PASS findings | Yes |
| 18 | `partial_evidence` | `collection_integrity` | `partial_evidence` | Mixed success + endpoint failures produce partial evidence with explicit partial errors | Yes |
| 19 | `session_expiration` | `isolation_and_lifecycle` | `session_expiration` | Mid-collection session token expiration (`401` after initial handshake) handled gracefully | Yes |
| 20 | `mid_collection_cancellation` | `isolation_and_lifecycle` | `mid_collection_cancellation` | AbortSignal cancels mid-run cleanly (`status: cancelled`); WinRM/vSphere session cleanup invoked | Yes |
| 21 | `unsupported_vendor_version` | `protocol_parsing` | `unsupported_vendor_version` | Unsupported vendor (`unsupported_sim_vendor_v0`) fails closed as `unsupported`; never becomes PASS | Yes |
| 22 | `target_scope_mismatch` | `authorization` | `target_scope_mismatch` | Authorization scope mismatch blocks all targets (`OUT_OF_SCOPE`); zero evidence collected | Yes |
| 23 | `duplicate_evidence` | `collection_integrity` | `duplicate_evidence` | Injected duplicate evidence records are deterministically deduplicated with finding ref remapping | Yes |
| 24 | `cross_target_evidence_isolation` | `isolation_and_lifecycle` | `cross_target_evidence_isolation` | Verifies zero evidence bleed between concurrent/multi-target assets (`assetId` strict binding) | Yes |
