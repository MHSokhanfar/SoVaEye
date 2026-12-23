# GitHub Repository Configuration Plan & Checklist

> **Current Status:** Repository-side GitHub settings are **NOT YET ACTIVE** because no public GitHub repository has been created or configured. This checklist clearly separates settings **already prepared in repository files** from settings **that must be enabled in GitHub's web UI or via GitHub CLI (`gh`)** after maintainer authorization.

---

## 1. Settings Prepared in Repository Files (Ready Locally)

| Setting | File Path | Status | Action Needed Before Launch |
| :--- | :--- | :--- | :--- |
| **Issue Forms** | `.github/ISSUE_TEMPLATE/{bug_report.yml, feature_request.yml, config.yml}` | **Prepared in repo** | Active automatically once pushed to GitHub |
| **Pull Request Template** | `.github/pull_request_template.md` | **Prepared in repo** | Active automatically once pushed to GitHub |
| **CI Pipeline** | `.github/workflows/ci.yml` | **Prepared in repo** | Runs automatically on first push/PR to `main`; validate on GitHub runners after push |
| **Release Candidate Verification Workflow** | `.github/workflows/release-verification.yml` | **Prepared in repo** | Manual `workflow_dispatch` only; verify after push |
| **Dependabot Updates** | `.github/dependabot.yml` | **Prepared in repo** | Active once pushed and Dependabot is enabled in GitHub Security settings |
| **Code Owners** | `.github/CODEOWNERS` | **Prepared (template)** | **Required edit:** Replace `@REPLACE_WITH_MAINTAINER_GITHUB_HANDLE` with actual GitHub handle before enabling Code Owner branch protection |
| **Canonical Label Definitions** | `.github/labels.yml` | **Prepared in repo** | Sync to GitHub labels after repository creation (25 labels covering type, `P0`–`P4`, triage stages, `ci`, `dependencies`) |
| **Git Hygiene & Line Endings** | `.gitignore`, `.gitattributes` | **Prepared in repo** | Excludes `data/`, `*.sqlite*`, `.env*` (except `.env.example`), `release/`, `dist/`, `metadata.json`, private keys |
| **Community & Policy Docs** | `README.md`, `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SUPPORT.md`, `ROADMAP.md`, `CHANGELOG.md`, `THIRD_PARTY_NOTICES.md` | **Prepared in repo** | Review contact links (`mhusokhanfar@gmail.com`) and replace `<GITHUB_REPO_URL>` in announcements after repo creation |

---

## 2. Settings Requiring GitHub Web UI / CLI Configuration (Post-Creation)

Enable each control immediately after creating the repository (ideally while the repository is still **Private**, before switching visibility to **Public**):

| # | GitHub Setting | Recommended Configuration | Verification Step |
| :--- | :--- | :--- | :--- |
| 1 | **Default Branch** | `main` | Settings → General → Default branch = `main` |
| 2 | **Branch Protection / Ruleset (`main`)** | Require pull request before merging; require at least 1 approval (adjust if solo maintainer via bypass rule); dismiss stale approvals on new commits; require conversation resolution; block force pushes; block branch deletion; require linear history or squash/merge policy | Settings → Rules → Rulesets (`main`) |
| 3 | **Required Status Checks** | Require `Typecheck, Tests, Build & Hygiene` (from `.github/workflows/ci.yml`) to pass before merge; require branch up-to-date before merge | Add required check immediately after first successful `ci.yml` run on GitHub |
| 4 | **Code Owner Reviews** | Enable after updating `@REPLACE_WITH_MAINTAINER_GITHUB_HANDLE` in `.github/CODEOWNERS` | Verify PR touching `/server.ts` or `/src/iam/` auto-requests owner review |
| 5 | **GitHub Actions Permissions** | Workflow default `GITHUB_TOKEN` permissions = **Read repository contents and packages permissions**; require approval for first-time contributors' fork PR workflows; allow only verified/SHA-pinned actions where policy allows | Settings → Actions → General |
| 6 | **Private Vulnerability Reporting & Security Advisories** | Enable **Private vulnerability reporting** and **Security advisories** | Security → Advisories → Confirm "Report a vulnerability" button appears |
| 7 | **Dependabot Alerts & Security Updates** | Enable Dependency Graph, Dependabot alerts, and Dependabot security updates | Settings → Code security |
| 8 | **Secret Scanning & Push Protection** | Enable **Secret scanning** and **Push protection** (available on public GitHub repositories) | Settings → Code security → Secret scanning |
| 9 | **GitHub Discussions** | Enable Discussions and create the 7 categories: `General`, `Questions & Answers`, `Ideas`, `Show and Tell`, `Deployment and Integration`, `Security Research`, `Development` | Settings → Features → Discussions |
| 10 | **Labels** | Sync all 25 labels from `.github/labels.yml` (`bug`, `security`, `enhancement`, `documentation`, `performance`, `usability`, `architecture`, `good first issue`, `help wanted`, `needs reproduction`, `needs investigation`, `blocked`, `accepted`, `duplicate`, `priority: P0`..`P4`, `triage: needs-triage`, `triage: in-progress`, `triage: review`, `dependencies`, `ci`) | Issues → Labels |
| 11 | **Milestones** | Create initial milestones: `v1.0.2 (Patch & Platform Validation)` and `v1.1.0 (Modularity & Orchestration)` (no hard calendar dates) | Issues → Milestones |
| 12 | **Release Permissions** | Restrict tag creation matching `v*` via Tag Ruleset so only repository admins/maintainers can push release tags (`v1.0.1`, etc.) and publish GitHub Releases | Settings → Rules → Tag rulesets (`v*`) |
| 13 | **Repository Metadata** | Description: `Enterprise defensive security assessment, infrastructure posture & governance platform (Single-Node Node.js + SQLite WAL)`; Topics: `cybersecurity`, `security-assessment`, `sarif`, `devsecops`, `appsec`, `sqlite`, `nodejs`, `typescript`, `open-source` | Repository About gear icon |
