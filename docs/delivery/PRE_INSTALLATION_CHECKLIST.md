# SoVaEye v1.0.0 — Pre-Installation Checklist

Complete and sign off on every prerequisite below before deploying **SoVaEye v1.0.0** in a customer pilot environment.

| # | Category | Requirement | Verified (Y/N) | Owner / Notes |
| :---: | :--- | :--- | :---: | :--- |
| 1 | **Scope Alignment** | Stakeholders acknowledge classification: `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL` (no HA clustering, no external DB, no native SSO/MFA). | [ ] | |
| 2 | **Vendor Validation Scope** | Stakeholders acknowledge external commercial vendor adapter validation is `0/11` (adapters are unit/mock/offline tested only). | [ ] | |
| 3 | **Compute Sizing** | Dedicated Linux VM/host provisioned with `2–4 vCPU` and `2–4 GB RAM`. | [ ] | |
| 4 | **Local Storage** | `>= 20 GB` local SSD (ext4/XFS) allocated for SQLite WAL database and online backup retention (NFS/SMB strictly excluded). | [ ] | |
| 5 | **Node.js Runtime** | Node.js `>= 22.0.0` LTS installed and verified (`node -v`). | [ ] | |
| 6 | **TLS Reverse Proxy** | Reverse proxy (Nginx/Caddy/Envoy) and valid TLS 1.2+/1.3 certificate ready for `https://` termination. | [ ] | |
| 7 | **Network Segmentation** | Inbound access restricted to approved corporate VPN / SecOps subnets; outbound egress rules reviewed. | [ ] | |
| 8 | **Secret Management** | Enterprise secret manager ready to vault `SOVAEYE_PROVIDER_SECRET_KEY` (256-bit key) and temporary `SOVAEYE_BOOTSTRAP_TOKEN`. | [ ] | |
| 9 | **Off-Site Backup Target (Optional)** | If enabling off-site DR, HTTPS S3-compatible bucket, dedicated least-privilege IAM credentials, and PEM CA bundle (if private) provisioned. | [ ] | |
| 10 | **Outbound Integration Allowlists (Optional)** | Explicit security approval obtained for any hostnames added to `SOVAEYE_DELIVERY_ALLOWED_HOSTS` or `SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS`. | [ ] | |
| 11 | **Artifact Integrity** | Customer has downloaded `sovaeye-1.0.0.tar.gz`, `sovaeye-1.0.0.cdx.json`, `SHA256SUMS.txt`, and (once externally signed) detached signature files. | [ ] | |
| 12 | **Authorized Targets Policy** | Written internal authorization exists for all web, API, or infrastructure targets to be assessed. | [ ] | |
