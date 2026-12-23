# SoVaEye v1.0.0 — Administrator Handover Checklist

Use this formal handover checklist when transitioning a newly deployed **SoVaEye v1.0.0** pilot instance from the deployment team to the customer's Security Operations / Platform Administration team.

**Deployment Date:** `____________________`  
**Environment / Hostname:** `____________________`  
**Deployment Engineer:** `____________________`  
**Receiving Administrator:** `____________________`

---

## 1. Access, Identity & Secrets Handover

- [ ] Initial **Super Admin** credentials rotated / owned exclusively by the customer's designated primary administrator.
- [ ] First-run setup confirmed permanently locked (`requiresBootstrap: false`, replay returns `409`); `SOVAEYE_BOOTSTRAP_TOKEN` kept restricted (`0600`) in `/etc/sovaeye/sovaeye.env` as required by the `v1.0.0` production startup gate.
- [ ] `SOVAEYE_PROVIDER_SECRET_KEY` stored in the customer's enterprise secret manager with documented recovery access.
- [ ] Named operational users created under **Administration → Users** using least-privilege roles (non-Super Admin).
- [ ] Password reset and session revocation workflows demonstrated in **Administration → Users** and **Administration → Sessions**.

## 2. Operational Controls & Governance Handover

- [ ] **Administration → Installation & Config** verified with zero blocking errors.
- [ ] **Administration → System Health → Overview** self-health check executed and explained.
- [ ] **Administration → System Health → Security Posture** reviewed with receiving administrator.
- [ ] **Administration → System Operations → Performance & Capacity** baseline recorded for single-node monitoring.
- [ ] **Administration → Audit & Governance** hash-chain verification and compliance controls reviewed.

## 3. Backup, DR & Lifecycle Handover

- [ ] Verified baseline local online backup created under **Administration → Backup & Recovery**.
- [ ] Automated local backup schedule and retention thresholds configured and agreed.
- [ ] Off-site S3-compatible replication tested (or explicitly documented as deferred).
- [ ] At least one backup/restore preflight drill completed per [Backup & Restore Validation](./BACKUP_RESTORE_VALIDATION.md).
- [ ] Systemd service management (`systemctl status/restart/stop sovaeye`) and log inspection (`journalctl -u sovaeye`) demonstrated.

## 4. Artifact & Documentation Package Delivered

- [ ] Verified release package (`sovaeye-1.0.0.tar.gz`) and `SHA256SUMS.txt` archived in customer artifact repository.
- [ ] CycloneDX 1.5 SBOM (`sovaeye-1.0.0.cdx.json`), `LICENSE`, and `THIRD_PARTY_NOTICES.md` provided to customer legal/security teams.
- [ ] Customer Deployment, Upgrade/Rollback, Incident/Troubleshooting, and Known Limitations & Residual Risks documents handed over and acknowledged.
- [ ] Receiving stakeholders explicitly acknowledged `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL` classification and `0/11` live external vendor validation scope.

**Deployment Sign-Off:** `____________________`  **Date:** `__________`  
**Customer Admin Sign-Off:** `____________________`  **Date:** `__________`
