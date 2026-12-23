# Outbound Integration & Delivery Framework

SoVaEye integrates with operational tooling through a fail-closed, SQLite-backed delivery engine (`src/integrations/`) and encrypted secret storage (`src/ai/secretVault.ts`).

---

## Core Integration Subsystems

| Subsystem | Location | Key Controls |
| :--- | :--- | :--- |
| **Durable Webhook Delivery Engine** | `src/integrations/delivery/` | SQLite-backed queue (`webhook_deliveries`), bounded batch claiming (`claimNextDeliveries`), exponential backoff retry, lease recovery on restart, dead-letter quarantine & manual replay |
| **Slack Incoming Webhooks** | `src/integrations/slack/` | Host allowlist (`hooks.slack.com`), encrypted webhook URLs via `SecretVault`, sanitized alert formatting, SSRF & IP-pinned TLS enforcement |
| **Splunk HEC (`useACK=0`)** | `src/integrations/splunk/` | CIM 5.x mapping engine, custom CIM profile management, fan-out producer, loopback & TLS transport guards |
| **Splunk Enterprise Security (REST)** | `src/integrations/splunk/es/` | Dedicated granular RBAC permissions, read-only retrieval, controlled notable/investigation triage mutations with audit reconciliation ledger |
| **Off-Site S3 Backup Replication** | `src/ops/remoteStorageProvider.ts`, `src/ops/backupReplication.ts` | Native AWS SigV4 signing, SHA-256 read-back verification, SSRF guardrails, `SecretVault` encrypted keys *(Tier 1 local protocol simulation `16/16 PASS`; live AWS/MinIO/Ceph/R2 `NOT EXECUTED`)* |
| **Optional AI Providers** | `src/ai/` | Server-side execution only, AES-256-GCM key storage, zero client API-key exposure, strict evidence-grounded prompt boundaries |

---

## Circuit Breakers & Resilience

External integrations are isolated behind `CircuitBreakerRegistry` (`src/ops/reliability/`) so downstream timeouts or HTTP 5xx storms open per-target breakers without degrading core authentication, UI responsiveness, or SQLite persistence.
