# Community Feedback Lifecycle, Triage & Prioritization Workflow

External feedback from security engineers, operators, and contributors drives SoVaEye's ongoing improvement. This document defines a lightweight, sustainable triage model maintained by **Mohammad Hossein Sokhanfar** (with community participation) without fabricating response-time SLAs or an external support team.

---

## 1. Triage Lifecycle Stages

Every incoming GitHub Issue or Pull Request moves through six clear stages:

```text
New  -->  Needs Triage  -->  Accepted  -->  In Progress  -->  Review  -->  Completed
```

| Stage | Label / Indicator | Meaning |
| :--- | :--- | :--- |
| **New** | *(no triage label yet)* | Freshly opened issue or PR awaiting initial hygiene check |
| **Needs Triage** | `triage: needs-triage` | Maintainer is checking reproducibility, security impact, scope, and duplicates (`needs reproduction` / `needs investigation` applied if info is missing) |
| **Accepted** | `accepted` | Validated and approved for work, assigned a priority (`priority: P0`–`P4`) and optionally `help wanted` / `good first issue` |
| **In Progress** | `triage: in-progress` | Actively being implemented or investigated by the maintainer or a contributor |
| **Review** | `triage: review` | Pull request opened with tests and documentation; undergoing code, security, and CI review |
| **Completed** | *(closed / merged)* | Merged with regression tests, `CHANGELOG.md` entry, and verified CI pass (or closed with clear rationale if duplicate/out-of-scope/stale) |

---

## 2. Prioritization Model (`P0` – `P4`)

| Priority | Label | Scope |
| :--- | :--- | :--- |
| **P0** | `priority: P0` | **Critical security or data integrity:** Auth/RBAC bypass, SSRF/secret leakage, SQLite corruption, backup/restore failure, audit hash-chain break |
| **P1** | `priority: P1` | **Major functional failure:** Broken core scanner execution, findings triage failure, report export crash, production startup/migration regression |
| **P2** | `priority: P2` | **Important product improvement:** High-value defensive scanners, compliance controls, UX clarity, `server.ts` modularization, platform compatibility fixes |
| **P3** | `priority: P3` | **Normal enhancement:** Incremental features, optional workflow improvements, expanded test fixtures, non-critical documentation additions |
| **P4** | `priority: P4` | **Minor polish:** Copy refinements, minor visual alignment, small refactors, low-impact ergonomics |

---

## 3. Handling Each Feedback Type

| Feedback Type | Intake Channel | Maintainer Action |
| :--- | :--- | :--- |
| **Bug Reports** | Bug Report issue form (`bug`) | Verify reproduction steps, OS, and Node.js version; check for leaked secrets; assign `P0`/`P1`/`P2`; request deterministic minimal reproduction if missing (`needs reproduction`). |
| **Security Reports** | Private Vulnerability Reporting or `mhusokhanfar@gmail.com` (`SECURITY.md`) | Acknowledge privately, validate impact and affected versions, coordinate fix on a private branch/advisory, add regression test, publish advisory & patched release. **If posted publicly by mistake**, redact sensitive details promptly and move to private advisory. |
| **Feature Requests** | Feature Request form (`enhancement`) or Discussions → Ideas | Evaluate defensive value, architectural fit (single-node SQLite baseline), RBAC/audit implications, and maintenance cost before marking `accepted`. |
| **Documentation Improvements** | Issue or PR (`documentation`) | Verify claims strictly against actual code/tests; reject language that inflates validation status or implies unsupported guarantees. |
| **Integration Requests** | Issue or Discussions → Deployment and Integration | Require read-only/defensive scope, SSRF/TLS egress safety, AES-256-GCM credential handling, and clear distinction between mock/local verification vs. live vendor validation (`blocked` if awaiting hardware lab). |
| **Pull Requests** | PR template | Check CI status (`tsc --noEmit`, tests, build, hygiene, secret scan), security checklist, regression tests, and backward compatibility; review constructively and attribute contributor in `CHANGELOG.md`. |
| **Performance Reports** | Issue (`performance`) | Request sanitized workload metrics (finding count, DB size, Node.js version, disk type—local POSIX vs. network mount, heap/latency observations) before optimizing. |
| **Compatibility Reports** | Issue or Discussions → Deployment and Integration | Record exact Linux distribution, kernel/SELinux mode, Node.js version, reverse proxy (Nginx/Apache), or S3 endpoint details; link to checklists in `docs/pilot/`. |

---

## 4. Operational Triage Guidelines

- **Reproducing Bugs:** Confirm failure against a clean local run (`NODE_ENV=production` or `npm test`) before accepting a fix; convert confirmed bugs into deterministic unit/integration regression tests.
- **Requesting Sanitized Diagnostic Evidence:** Ask reporters for redacted `GET /api/health` output, relevant error codes, OS/Node versions, and scrubbed logs. Explicitly remind reporters never to attach `.env`, SQLite files, session cookies, API keys, or private customer targets.
- **Avoiding Duplicates:** Search open and recently closed issues first; when a duplicate is confirmed, comment with a direct link to the canonical issue, transfer any unique reproduction detail, apply `duplicate`, and close politely.
- **Closing Stale Issues:** If an issue marked `needs reproduction` receives no follow-up after a reasonable waiting period (e.g., 30 days), leave a polite closing comment noting it can be reopened anytime with reproduction details.
- **Rejecting Unsafe Feature Requests:** Firmly decline requests that weaken defensive posture—such as offensive exploitation payloads, disabling SSRF/private-IP guards globally, bypassing RBAC/CSRF/audit chains, or storing plaintext credentials—explaining the security rationale clearly.
- **Handling Breaking Changes:** Avoid breaking changes in patch/minor releases. Any unavoidable breaking change requires explicit discussion, migration notes, deprecation notice (where feasible), and a major version bump (unless required to close a critical `P0` vulnerability).
- **Recognizing External Contributors:** Credit accepted code, security research (with reporter consent), and verified platform validation contributions in `CHANGELOG.md` and GitHub Release notes.

---

## 5. GitHub Discussions Categories

Enable these 7 categories in GitHub Repository Settings → Discussions:

1. **General** — Project announcements, release updates, and community news
2. **Questions & Answers** — Setup, configuration, and usage help
3. **Ideas** — Early-stage proposals and UX feedback
4. **Show and Tell** — Community labs, custom modules, and deployment write-ups
5. **Deployment and Integration** — Linux distros, `systemd`, Nginx/Apache, S3 DR, Splunk/Slack
6. **Security Research** — Non-sensitive defensive methodology, SARIF/CWE mappings, hardening patterns
7. **Development** — Architecture, refactoring `server.ts`, SQLite schema design, contributor help
