# SoVaEye — Stage 8P: Role & Permission Matrix

**Product Owner:** Mohammad Hossein Sokhanfar  
**Stage:** Stage 8P — Enterprise Identity, Authentication, User Management & RBAC  
**Catalog Totals:** **55 Granular Permissions** across **14 Functional Domains** · **7 Protected System Roles**

---

## 1. Built-In Protected System Roles Summary

All 7 built-in system roles are seeded atomically on startup (`is_system = 1`, `is_protected = 1`) and cannot be modified or deleted. Custom roles may be created from scratch or duplicated from any built-in role.

| System Role | Slug | Permissions | Intended Persona |
| --- | --- | :---: | --- |
| **Super Admin** | `super_admin` | **55 / 55** | Platform owner with unrestricted IAM, RBAC, security, integration, and disaster recovery authority. Protected by Last-Super-Admin safeguards. |
| **Administrator** | `administrator` | **53 / 55** | Enterprise operational admin (all permissions except `users.delete` and `backups.restore`; cannot elevate to or modify Super Admins). |
| **Security Manager** | `security_manager` | **25 / 55** | Leads assessments, findings, modules, infrastructure, simulation, reporting, and read-only audit/settings/operations visibility without IAM mutation rights. |
| **SOC Analyst** | `soc_analyst` | **16 / 55** | Executes web/API, infrastructure, and simulation assessments; triages findings; exports reports; read-only delivery queue visibility. |
| **Integration Operator** | `integration_operator` | **15 / 55** | Manages Splunk HEC, per-integration Splunk CIM profiles, Slack webhooks, and outbound delivery retries/cancellations without IAM or assessment execution access. |
| **Auditor** | `auditor` | **15 / 55** | Compliance and governance reviewer with read-only visibility across IAM, integrations, settings, backups, and assessments plus `audit.export` and `reports.export`. |
| **Viewer** | `viewer` | **6 / 55** | Strictly read-only access to assessments, findings, modules, infrastructure inventory, simulations, and reports. |

---

## 2. Granular Permission Catalog (55 Permissions across 14 Domains)

Legend: **SA** = Super Admin, **ADM** = Administrator, **SM** = Security Manager, **SOC** = SOC Analyst, **IOP** = Integration Operator, **AUD** = Auditor, **VWR** = Viewer. (`*` = sensitive permission).

### Domain 1 — Users (`users`, 8 permissions)
| Permission Key | SA | ADM | SM | SOC | IOP | AUD | VWR |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `users.view` | Y | Y | - | - | - | Y | - |
| `users.create` * | Y | Y | - | - | - | - | - |
| `users.update` * | Y | Y | - | - | - | - | - |
| `users.disable` * | Y | Y | - | - | - | - | - |
| `users.delete` * | Y | - | - | - | - | - | - |
| `users.assign_roles` * | Y | Y | - | - | - | - | - |
| `users.reset_password` * | Y | Y | - | - | - | - | - |
| `users.sessions.manage` * | Y | Y | - | - | - | - | - |

### Domain 2 — Roles & Permissions (`roles`, 5 permissions)
| Permission Key | SA | ADM | SM | SOC | IOP | AUD | VWR |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `roles.view` | Y | Y | - | - | - | Y | - |
| `roles.create` * | Y | Y | - | - | - | - | - |
| `roles.update` * | Y | Y | - | - | - | - | - |
| `roles.delete` * | Y | Y | - | - | - | - | - |
| `roles.assign_permissions` * | Y | Y | - | - | - | - | - |

### Domain 3 — Security Assessments (`assessments`, 6 permissions)
| Permission Key | SA | ADM | SM | SOC | IOP | AUD | VWR |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `assessments.view` | Y | Y | Y | Y | Y | Y | Y |
| `assessments.create` | Y | Y | Y | Y | - | - | - |
| `assessments.execute` * | Y | Y | Y | Y | - | - | - |
| `assessments.cancel` | Y | Y | Y | Y | - | - | - |
| `assessments.delete` * | Y | Y | Y | - | - | - | - |
| `assessments.export` | Y | Y | Y | Y | - | Y | - |

### Domain 4 — Findings (`findings`, 3 permissions)
| Permission Key | SA | ADM | SM | SOC | IOP | AUD | VWR |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `findings.view` | Y | Y | Y | Y | Y | Y | Y |
| `findings.update` | Y | Y | Y | Y | - | - | - |
| `findings.export` | Y | Y | Y | Y | - | Y | - |

### Domain 5 — Assessment Modules (`modules`, 2 permissions)
| Permission Key | SA | ADM | SM | SOC | IOP | AUD | VWR |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `modules.view` | Y | Y | Y | Y | - | - | Y |
| `modules.manage` * | Y | Y | Y | - | - | - | - |

### Domain 6 — Infrastructure (`infrastructure`, 3 permissions)
| Permission Key | SA | ADM | SM | SOC | IOP | AUD | VWR |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `infrastructure.view` | Y | Y | Y | Y | - | - | Y |
| `infrastructure.manage` * | Y | Y | Y | - | - | - | - |
| `infrastructure.execute` * | Y | Y | Y | Y | - | - | - |

### Domain 7 — Simulation (`simulation`, 3 permissions)
| Permission Key | SA | ADM | SM | SOC | IOP | AUD | VWR |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `simulation.view` | Y | Y | Y | Y | - | - | Y |
| `simulation.execute` | Y | Y | Y | Y | - | - | - |
| `simulation.manage` * | Y | Y | Y | - | - | - | - |

### Domain 8 — Integrations (`integrations`, 5 permissions)
| Permission Key | SA | ADM | SM | SOC | IOP | AUD | VWR |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `integrations.view` | Y | Y | Y | - | Y | Y | - |
| `integrations.create` * | Y | Y | - | - | Y | - | - |
| `integrations.update` * | Y | Y | - | - | Y | - | - |
| `integrations.delete` * | Y | Y | - | - | Y | - | - |
| `integrations.test` | Y | Y | - | - | Y | - | - |

### Domain 9 — Splunk HEC & CIM (`splunk`, 2 permissions)
| Permission Key | SA | ADM | SM | SOC | IOP | AUD | VWR |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `splunk.manage` * | Y | Y | - | - | Y | - | - |
| `splunk.cim_profile.manage` * | Y | Y | - | - | Y | - | - |

### Domain 10 — Slack (`slack`, 1 permission)
| Permission Key | SA | ADM | SM | SOC | IOP | AUD | VWR |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `slack.manage` * | Y | Y | - | - | Y | - | - |

### Domain 11 — Webhooks & Deliveries (`webhooks`, 4 permissions)
| Permission Key | SA | ADM | SM | SOC | IOP | AUD | VWR |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `webhooks.manage` * | Y | Y | - | - | Y | - | - |
| `deliveries.view` | Y | Y | Y | Y | Y | Y | - |
| `deliveries.retry` * | Y | Y | - | - | Y | - | - |
| `deliveries.cancel` * | Y | Y | - | - | Y | - | - |

### Domain 12 — Reports (`reports`, 2 permissions)
| Permission Key | SA | ADM | SM | SOC | IOP | AUD | VWR |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `reports.view` | Y | Y | Y | Y | Y | Y | Y |
| `reports.export` | Y | Y | Y | Y | - | Y | - |

### Domain 13 — Audit (`audit`, 2 permissions)
| Permission Key | SA | ADM | SM | SOC | IOP | AUD | VWR |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `audit.view` | Y | Y | Y | - | - | Y | - |
| `audit.export` * | Y | Y | - | - | - | Y | - |

### Domain 14 — System, Settings, AI Providers & Backups (`system`, 9 permissions)
| Permission Key | SA | ADM | SM | SOC | IOP | AUD | VWR |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `settings.view` | Y | Y | Y | - | - | Y | - |
| `settings.manage` * | Y | Y | - | - | - | - | - |
| `ai_providers.view` | Y | Y | Y | - | - | - | - |
| `ai_providers.manage` * | Y | Y | - | - | - | - | - |
| `backups.view` | Y | Y | - | - | - | Y | - |
| `backups.create` * | Y | Y | - | - | - | - | - |
| `backups.restore` * | Y | - | - | - | - | - | - |
| `system.operations.view` | Y | Y | Y | - | - | Y | - |
| `system.operations.manage` * | Y | Y | - | - | - | - | - |

---

## 3. Route-to-Permission Enforcement Map (Selected Critical Endpoints)

| Route Group | Required Permission(s) |
| --- | --- |
| `GET/POST/PATCH/DELETE /api/iam/users*` | `users.view`, `users.create`, `users.update`, `users.disable`, `users.assign_roles`, `users.reset_password`, `users.delete` |
| `GET/POST/PATCH/PUT/DELETE /api/iam/roles*`, `/api/iam/permissions` | `roles.view`, `roles.create`, `roles.update`, `roles.assign_permissions`, `roles.delete` |
| `GET/DELETE /api/iam/sessions*`, `/api/admin/sessions*` | `users.sessions.manage` |
| `GET /api/integrations/splunk*` | `integrations.view` |
| `POST/PUT/PATCH/DELETE /api/integrations/splunk*` | `splunk.manage` (`PUT /:id/cim-profile` requires `splunk.cim_profile.manage`; `POST /:id/test` requires `integrations.test`) |
| `GET/POST/PUT/DELETE /api/integrations/slack*` | `integrations.view`, `slack.manage`, `integrations.test` |
| `GET/POST /api/integrations/deliveries*` | `deliveries.view`, `webhooks.manage`, `deliveries.retry`, `deliveries.cancel` |
| `GET/POST/DELETE /api/assessments*`, `POST /api/assess*` | `assessments.view`, `assessments.execute`, `assessments.cancel`, `assessments.delete` |
| `GET /api/audit-events`, `GET /api/audit-events/export` | `audit.view`, `audit.export` |
| `GET/POST /api/ops/backups*`, `POST /api/ops/backups/restore` | `backups.view`, `backups.create`, `backups.restore` |
| `GET/POST/PATCH/DELETE /api/ai-providers*` | `ai_providers.view`, `ai_providers.manage` |
