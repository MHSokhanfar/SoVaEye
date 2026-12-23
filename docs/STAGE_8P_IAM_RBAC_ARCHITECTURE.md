# SoVaEye — Stage 8P: Enterprise IAM & RBAC Architecture

**Product Owner:** Mohammad Hossein Sokhanfar  
**Stage:** Stage 8P — Enterprise Identity, Authentication, User Management & RBAC  
**Classification:** `Pilot-Ready`  

---

## 1. Architectural Overview

Stage 8P replaces SoVaEye's legacy single-operator passcode authentication mechanism with a persistent, multi-user **Enterprise Identity and Access Management (IAM)** and **Role-Based Access Control (RBAC)** subsystem stored in SQLite WAL (Migration v8) and enforced centrally across all backend Express APIs and frontend workspaces.

### Core Design Principles
1. **Backend-Authoritative Fail-Closed Enforcement:** UI navigation hiding is a usability layer only. Every protected API route in `server.ts`, `src/iam/iamRouter.ts`, and `src/integrations/splunk/splunkAdminRouter.ts` independently verifies authentication and granular permissions server-side, failing closed with HTTP `401 AUTH_REQUIRED` or `403 RBAC_PERMISSION_DENIED`.
2. **Additive Persistence (Zero Breaking Schema Mutations):** Historical SQLite Migrations v1 through v7 remain untouched. Migration v8 (`v8_enterprise_iam_rbac`) introduces 8 normalized IAM/RBAC tables with foreign-key cascading and uniqueness constraints.
3. **Zero Client-Side Secret Storage:** Browser sessions use `HttpOnly` cookies (`sovaeye_session`) paired with per-session in-memory CSRF tokens (`X-CSRF-Token`). Zero session tokens, CSRF tokens, passwords, or reset tokens are persisted in `localStorage` or `sessionStorage`.
4. **Least Privilege & Anti-Escalation:** Built-in system roles are immutable. Non-Super-Admin users cannot create roles, edit role permissions, or assign roles containing permissions they do not themselves hold, nor can they elevate their own roles or target Super Admin accounts.
5. **Legacy Auth Retirement:** Legacy single-operator claim and login routes (`POST /api/infrastructure/auth/claim`, `POST /api/infrastructure/auth/login`) are permanently retired with HTTP `410 LEGACY_AUTH_DISABLED`.

---

## 2. Database Schema (SQLite Migration v8 — `v8_enterprise_iam_rbac`)

Defined in `src/ops/database.ts`:

| Table | Purpose | Key Columns & Constraints |
| --- | --- | --- |
| `iam_users` | Multi-user identity store | `id` (PK), `username` (UNIQUE, NOCASE), `email` (UNIQUE, NOCASE, nullable), `display_name`, `password_hash`, `password_version` (`scrypt-v1`), `status` (`active` \| `disabled` \| `locked`), `must_change_password`, `failed_login_attempts`, `locked_until`, `last_login_at`, `last_login_ip`, `created_by`, `created_at`, `updated_at` |
| `iam_roles` | Protected system & custom roles | `id` (PK), `slug` (UNIQUE, NOCASE), `name` (UNIQUE, NOCASE), `description`, `is_system`, `is_protected`, `created_by`, `created_at`, `updated_at` |
| `iam_permissions` | Authoritative 55-permission catalog | `key` (PK), `domain`, `name`, `description`, `is_sensitive` |
| `iam_user_roles` | Many-to-many user-to-role assignments | `(user_id, role_id)` composite PK, `assigned_by`, `assigned_at`, `ON DELETE CASCADE` |
| `iam_role_permissions` | Many-to-many role-to-permission grants | `(role_id, permission_key)` composite PK, `granted_by`, `granted_at`, `ON DELETE CASCADE` |
| `iam_sessions` | Multi-user session ledger | `id` (PK), `user_id` (FK), `token_hash` (UNIQUE SHA-256), `csrf_token_hash` (SHA-256), `issued_at`, `expires_at`, `last_seen_at`, `revoked_at`, `revoked_reason`, `ip_address`, `user_agent`, `auth_method` |
| `iam_bootstrap_state` | Single-row (`id = 1`) immutable bootstrap lock | `id` (`CHECK (id = 1)`), `is_bootstrapped`, `bootstrapped_at`, `bootstrapped_user_id`, `bootstrap_method` (`web_ui` \| `api` \| `cli`) |
| `iam_password_resets` | Single-use expiring admin password reset tokens | `id` (PK), `user_id` (FK), `token_hash` (UNIQUE SHA-256), `expires_at`, `used_at`, `created_by`, `created_at` |

---

## 3. Backend Module Architecture (`src/iam/`)

| File | Responsibility |
| --- | --- |
| `src/iam/types.ts` | Strongly typed DTOs, 55-key `PermissionKey` union, 7 `SystemRoleSlug` union, `IamAuthenticatedActor`, and `IamError` with structured HTTP status & machine codes. |
| `src/iam/passwordPolicy.ts` | Input validators (`validateUsername`, `validateEmail`, `validateDisplayName`, `validateRoleName`), password complexity enforcement (`minLength = 12`, `maxLength = 128`, mixed case, digit, symbol, common-password blocklist, username/email exclusion), salted `scrypt-v1` hashing (`N=32768, r=8, p=1`), constant-time verification & dummy verification, SHA-256 token hashing, and `timingSafeEqualStrings`. |
| `src/iam/permissionCatalog.ts` | Authoritative registry of all **55 granular permissions** across **14 functional domains** and all **7 protected built-in system roles**. |
| `src/iam/iamRepository.ts` | Parameterized SQLite persistence, transactional `BEGIN IMMEDIATE` atomic bootstrap (`atomicBootstrapSuperAdmin`), catalog seeding (`seedCatalogIfNeeded`), user/role/session/reset queries, and `countActiveSuperAdmins`. |
| `src/iam/iamService.ts` | Core IAM business logic: bootstrap governance, login with account lockout & sliding-window IP rate limiting, session issuance/rotation/revocation, CSRF token lifecycle, forced password rotation, single-use password reset, user CRUD, custom role CRUD/duplication, privilege-escalation guards, last-Super-Admin safeguards, and secret-free audit emission. |
| `src/iam/rbacMiddleware.ts` | Express middleware factory (`createRbacGuards`): Bearer & `HttpOnly` cookie session resolution, cookie CSRF + Origin verification on mutating HTTP methods, `PASSWORD_CHANGE_REQUIRED` enforcement, `requireAuth`, `requirePermission`, `requireAnyPermission`, and `rbac.authorization.denied` audit logging. |
| `src/iam/iamRouter.ts` | Express routers mounted at `/api/auth` (public status/bootstrap/login/password-reset + authenticated `/me`, `/logout`, `/change-password`, `/profile`, `/sessions`) and `/api/iam` (RBAC-protected users, roles, permissions, and sessions administration APIs). |
| `scripts/bootstrap-super-admin.ts` | Local non-interactive CLI bootstrap utility supporting environment variables or CLI flags, printing secret-free JSON output without opening any web session. |

---

## 4. Runtime & Route Integration

- **`src/ops/index.ts`:** Instantiates `IamService` inside `OperationalRuntime`, exposes `runtime.iamService`, and reports Enterprise IAM & RBAC diagnostics (`mode: 'enterprise_iam_rbac'`, `multiUserRbacAvailable: true`, `bootstrapped`, `totalUsers`, `activeSessions`, `systemRolesCount`, `customRolesCount`).
- **`src/integrations/splunk/splunkAdminRouter.ts`:** Accepts `authorizePermission` to enforce granular `integrations.view`, `splunk.manage`, `splunk.cim_profile.manage`, and `integrations.test` permissions on all Splunk HEC and CIM Profile endpoints.
- **`server.ts`:** Mounts `/api/auth` and `/api/iam`, enforces centralized RBAC guards across Assessments, Findings, Modules, Infrastructure, Simulation, AI Providers, Splunk HEC, Slack, Webhook Deliveries, Platform Settings, Backups, System Operations, and Audit Logs, adds `GET /api/audit-events/export` (`audit.export`, JSON & formula-safe CSV), delegates `/api/admin/sessions` to `iamService`, and retires legacy `/api/infrastructure/auth/claim` & `/login` with HTTP `410`.

---

## 5. Frontend Architecture

- **`src/context/OperatorAuthContext.tsx`:** Upgraded Enterprise IAM & RBAC auth context (`useAuth` + backward-compatible `useOperatorAuth` alias) using `credentials: 'include'` and in-memory `X-CSRF-Token` (`authHeaders`) with `hasPermission`, `hasAnyPermission`, and `hasAllPermissions`.
- **`src/components/auth/AuthScreen.tsx`:** Full-page fail-closed authentication gate handling Initial Super Admin Bootstrap, Enterprise Sign In, One-Time Password Reset completion, and Forced Password Rotation.
- **`src/components/auth/ProfileModal.tsx`:** Authenticated user profile drawer/modal for inspecting assigned roles & effective permissions, updating display name/email, rotating own password, revoking own sessions, and signing out.
- **`src/components/AppShell.tsx`:** RBAC-filtered sidebar navigation, Top-Bar User Menu dropdown (display name, primary role badge, My Profile, Sign Out), and honest `Pilot-Ready · Enterprise RBAC` footer indicator.
- **`src/components/admin/UsersAdminTab.tsx` & `RolesAdminTab.tsx`:** Full multi-user CRUD, role assignment, enable/disable/unlock, one-time reset token modal, session revocation, delete confirmation, 7 protected system roles viewer, and custom role creation/duplication/permission matrix editor.
- **`src/components/admin/SessionsAdminTab.tsx` & `AuditGovernanceTab.tsx`:** Multi-user session inspection & revocation; expanded IAM/RBAC/Audit filters plus RBAC-gated JSON & CSV audit log exports.
- **`src/App.tsx` & `AdministrationView.tsx` & `IntegrationsView.tsx`:** Full authentication gate, RBAC workspace/sub-tab filtering, permission-gated background fetches, and CSRF header propagation across all mutating UI requests.

---

## 6. Explicit Scope Boundaries (Not Implemented in Stage 8P)

The following capabilities are deliberately out of scope for Stage 8P and are **NOT** implemented:
- Multi-Factor Authentication (MFA / TOTP / WebAuthn)
- SAML 2.0 / OIDC Single Sign-On (SSO)
- LDAP / Active Directory external authentication binding
- SCIM user/group directory provisioning
- Multi-tenancy / organization partitioning
- External KMS / HSM key management integration
- Multi-node High Availability (HA) / distributed session store
