# Security Policy

**SoVaEye** is a defensive cybersecurity platform, and we take the security of the application and its users seriously. We appreciate responsible disclosure from security researchers, operators, and open-source contributors.

---

## Reporting a Vulnerability (Private Disclosure Only)

**Please do NOT open a public GitHub issue, pull request, or discussion for an exploitable security vulnerability.**

Instead, report vulnerabilities privately using one of the following channels:

1. **GitHub Private Security Advisories (Preferred):** Use the repository's **Security → Advisories → Report a vulnerability** workflow on GitHub once published.
2. **Direct Security Contact:** Email **Mohammad Hossein Sokhanfar** at `mhusokhanfar@gmail.com` with subject prefix `[SoVaEye Security]`.

### What to Include in a Report
- Affected SoVaEye version or commit SHA
- Component or endpoint affected (e.g., IAM/RBAC, SSRF guard, backup/restore, report exporter)
- Step-by-step reproduction steps or minimal proof of concept
- Observed security impact and preconditions (e.g., authenticated vs. unauthenticated)
- Sanitized logs only — **never include real customer data, production credentials, or private keys**

---

## Triage & Remediation Expectations

SoVaEye is maintained as an open-source project. While we cannot guarantee commercial 24/7 response SLAs, our best-effort disclosure workflow is:

1. **Acknowledgement:** We aim to acknowledge receipt of private vulnerability reports within **5 business days**.
2. **Triage & Validation:** We reproduce the issue, assess severity (Critical / High / Medium / Low), and confirm scope with the reporter.
3. **Remediation & Regression Testing:** Confirmed defects receive a fix, automated security regression tests, and an entry in `CHANGELOG.md` and the security findings register.
4. **Coordinated Disclosure:** We coordinate public advisory timing with the reporter once a patched release candidate or version is available. Reporters may opt in to credit in release notes.

---

## Supported Versions

| Version | Status | Security Updates |
| :--- | :--- | :--- |
| `1.0.x` (`v1.0.1` train) | Active | Security fixes and regression tests applied |
| `1.0.0` | Superseded by `1.0.1` | Upgrade to `1.0.1` recommended |
| `< 1.0.0` | Unsupported | Not supported |

---

## Security Scope & Honest Assurance Boundary

- **Internal Assurance:** SoVaEye undergoes internal security architecture reviews, automated security regression testing (`stage9k`, `stage10b`, `stage10c`, `stage10d`, `stage10e`), CycloneDX 1.5 SBOM tracking, and lockfile dependency vulnerability audits.
- **Explicit Limitation:** SoVaEye has **not** yet undergone an independent third-party penetration test or formal compliance certification (e.g., SOC 2, ISO 27001, FedRAMP). Deployments should remain behind TLS-terminating reverse proxies on controlled internal networks using least-privilege IAM roles.
- **Out of Scope:** Vulnerabilities requiring compromised host root access, intentional offline simulation fixtures (`evidence_origin: simulation`), or misconfigured deployments that explicitly disable production guards (`NODE_ENV=development` exposed publicly).
