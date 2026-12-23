# SoVaEye — Base Infrastructure Adapter Deployment & Onboarding Guide (Stage 8K)

## 1. Prerequisites & Operator Authentication

1. Configure a strong operator passcode via `SOVAEYE_OPERATOR_PASSCODE` in the server environment (see `.env.example` and `docs/STAGE_7I_DEPLOYMENT_GUIDE.md`).
2. Obtain written change-control authorization (`ticketOrReference`, `authorizingIdentity`, `expiresAt`) scoped to each exact target hostname before creating connection profiles or executing live checks.
3. Verify TLS trust chains on all HTTPS, WinRM (5986), and LDAPS (636) targets. SoVaEye rejects self-signed or untrusted certificates when `verifyServerCertificate: true` (enforced by default).
4. Remember the network safety boundary: `safeHttpClient.ts` blocks private RFC 1918, loopback, link-local, and cloud metadata IPs by default. For isolated private/air-gapped environments, use the **Offline Snapshot** (`offline_snapshot`) collection mode paired with the read-only PowerShell / POSIX Shell / PowerCLI collectors under `collectors/`.

---

## 2. Least-Privilege Read-Only Account Setup by Platform

| Adapter ID | Target Platform | Recommended Read-Only Account / Role | Enrollment Prerequisites |
|---|---|---|---|
| `windows_host_audit` | Windows Server / Workstation | Dedicated local or domain audit user in `Remote Management Users` + read-only WMI/CIM/Registry ACLs (no write/config rights) | Enable WinRM **HTTPS** listener on port `5986` with CA-signed certificate; disable plaintext port `5985` |
| `linux_host_audit` | Ubuntu / Debian / RHEL / Rocky / SLES | Dedicated non-root SSH user (`sovaeye_ro`) with SSH key auth and no write/sudo-edit access | Enroll exact server SSH host key fingerprint (`ssh-keyscan -t ed25519 <host> \| ssh-keygen -lf - -E sha256`) into `sshHostKeyRef.fingerprintSha256` |
| `vmware_esxi_vcenter` | VMware vCenter / ESXi | Built-in `Read-only` vSphere role scoped to target datacenter/cluster | Valid CA-signed vCenter HTTPS certificate on port `443` |
| `network_device_audit` | Cisco IOS-XE / Junos / FortiGate / MikroTik | Read-only monitoring/auditor account (Cisco privilege 1 / FortiGate `prof_admin` read-only REST profile / Junos `read-only` class / MikroTik `read` group) | CA-signed HTTPS management cert for REST/RESTCONF or enrolled SHA-256 SSH host key for SSH |
| `container_orchestration_audit` | Kubernetes | Dedicated `ServiceAccount` bound to a read-only `ClusterRole` granting `get`/`list` on `namespaces`, `nodes`, `pods`, `clusterroles`, `clusterrolebindings`, `networkpolicies`, `resourcequotas` (**explicitly omit `secrets` and `pods/exec`**) | Valid Kubernetes API Server HTTPS endpoint (`443`/`6443`) + short-lived ServiceAccount Bearer token |
| `cloud_posture_audit` | AWS / Azure / GCP | AWS `SecurityAudit` / `ReadOnlyAccess` scoped IAM user/role; Azure `Reader` / `Security Reader` App Registration; GCP `roles/viewer` + `roles/iam.securityReviewer` | Configure `region` (AWS), `subscriptionId`/`tenantId`/`clientId` (Azure), or `projectId` (GCP) in profile `adapterConfig` |
| `storage_backup_audit` | NetApp ONTAP / TrueNAS / Synology DSM / Veeam | Dedicated read-only API role (`readonly` ONTAP REST role, Veeam `Backup Viewer`, TrueNAS read-only API key) | CA-signed HTTPS management endpoint; zero volume/share/backup-delete permissions |
| `identity_infra_audit` | Active Directory / Entra ID / LDAPS | AD read-only domain user bound over **LDAPS port 636** (or WinRM HTTPS 5986); Entra ID App Registration with `Policy.Read.All` & `Organization.Read.All` | Valid CA-signed LDAPS certificate on Domain Controller (`636`) or Microsoft Graph OAuth2 client credentials |
| `security_product_audit` | Microsoft Defender / CrowdStrike / Wazuh / Elastic | Read-only security-posture API client (`Machine.Read.All`, CrowdStrike `Hosts:Read`, Elastic `monitoring_user` / read-only API key, Wazuh `readonly` role) | CA-signed HTTPS API endpoint; zero containment/quarantine/live-response scopes |
| `https_rest_baseline` | Generic HTTPS Infrastructure API | Read-only API token or API key (`GET`/`HEAD` only) | CA-signed HTTPS endpoint on authorized domain |
| `offline_evidence_bundle` | Any Air-Gapped / Offline Host | No live credentials required (`category: none`) | Sanitized JSON snapshot (`<= 512 KB`) exported via SoVaEye read-only collectors |

---

## 3. Recommended Rollout Workflow

1. **Register Credential Reference** (`Infrastructure` → `Connection Profiles` → `Add Credential Reference`): Prefer environment-variable references (`storageBackend: "env_reference"`) over ephemeral memory for recurring pilot assessments.
2. **Create Connection Profile**: Select the target adapter, explicit vendor connector, transport (`https_rest`, `ssh`, `winrm`, `ldaps`, or `offline_snapshot`), target host, locked `authorizationScope`, and SSH SHA-256 host key (when using SSH).
3. **Run Staged Connection Validation** (`Connection Testing` → `Test Connection`): Verify `configuration`, `credentials`, `reachability`, `authentication`, `platform_identification`, and `permissions` stages succeed before running collection.
4. **Run Read-Only Collection** (`Run Read-Only Collection`): Review `executionStatus`, SHA-256 evidence digests, normalized findings, and any `partialErrors` (e.g., HTTP 403 permission gaps) before exporting reports.
5. **External Lab Verification Gate**: Because all 11 adapters are currently verified only against unit tests, a real local loopback `ssh2.Server`, and deterministic mock protocol servers (**0/11 live vendor-verified**), run a pilot validation pass against a non-production staging target for each vendor prior to broad enterprise rollout.
