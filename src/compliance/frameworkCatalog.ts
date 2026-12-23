import type {
  ComplianceControlDefinition,
  ComplianceFrameworkDefinition,
  ComplianceFrameworkId,
} from './types';

/**
 * Authoritative versioned compliance framework catalog.
 *
 * Licensing & Copyright Compliance:
 * - ISO/IEC 27001:2022: Copyrighted by ISO/IEC. SoVaEye stores ONLY official Annex A
 *   control identifiers, theme names, and 100% original SoVaEye-authored summaries and
 *   assessment objectives — zero verbatim ISO standard prose is redistributed.
 * - NIST CSF 2.0: Published by the U.S. National Institute of Standards and Technology
 *   (U.S. Government work in the public domain; attribution provided per NIST guidance).
 * - CIS Critical Security Controls v8.1: Published by the Center for Internet Security
 *   under CC BY-NC-ND 4.0 for full text. SoVaEye stores ONLY official control/safeguard
 *   identifiers, Implementation Group labels, and 100% original SoVaEye-authored summaries
 *   — zero verbatim CIS safeguard prose is redistributed.
 */
export const COMPLIANCE_FRAMEWORKS: readonly ComplianceFrameworkDefinition[] = [
  {
    id: 'iso_27001_2022',
    name: 'ISO/IEC 27001:2022 (Annex A Controls)',
    shortName: 'ISO 27001:2022',
    version: '2022',
    publisher: 'ISO / IEC',
    releaseYear: 2022,
    officialReferenceUrl: 'https://www.iso.org/standard/27001',
    licensingStatus: 'identifiers_and_original_summaries_only',
    licensingNotice:
      'ISO/IEC 27001:2022 is copyrighted by ISO/IEC. This catalog contains official Annex A identifiers and original SoVaEye assessment summaries only; obtain the official standard directly from ISO/IEC for authoritative control text.',
    description:
      'Information security management system (ISMS) control reference across Organizational, People, Physical, and Technological themes.',
    categories: ['Organizational', 'People', 'Physical', 'Technological'],
  },
  {
    id: 'nist_csf_2_0',
    name: 'NIST Cybersecurity Framework (CSF) 2.0',
    shortName: 'NIST CSF 2.0',
    version: '2.0',
    publisher: 'National Institute of Standards and Technology (NIST)',
    releaseYear: 2024,
    officialReferenceUrl: 'https://www.nist.gov/cyberframework',
    licensingStatus: 'us_public_domain_with_attribution',
    licensingNotice:
      'NIST Cybersecurity Framework 2.0 is a U.S. Federal Government publication in the public domain within the United States. Attribution: National Institute of Standards and Technology (NIST CSWP 29, Feb 2024).',
    description:
      'Outcome-oriented cybersecurity governance and risk management taxonomy spanning Govern, Identify, Protect, Detect, Respond, and Recover functions.',
    categories: ['Govern', 'Identify', 'Protect', 'Detect', 'Respond', 'Recover'],
  },
  {
    id: 'cis_controls_v8_1',
    name: 'CIS Critical Security Controls v8.1',
    shortName: 'CIS Controls v8.1',
    version: '8.1',
    publisher: 'Center for Internet Security (CIS)',
    releaseYear: 2024,
    officialReferenceUrl: 'https://www.cisecurity.org/controls/v8-1',
    licensingStatus: 'identifiers_and_original_summaries_only',
    licensingNotice:
      'CIS Critical Security Controls v8.1 full text is licensed by CIS under CC BY-NC-ND 4.0 and requires commercial licensing for verbatim redistribution. SoVaEye includes official Control/Safeguard IDs and original assessment summaries only.',
    description:
      'Prioritized technical and operational safeguard baseline organized across Implementation Groups (IG1, IG2, IG3).',
    categories: [
      'Data Protection',
      'Secure Configuration',
      'Account & Access Control',
      'Vulnerability Management',
      'Audit Log Management',
      'Malware & Endpoint Defense',
      'Data Recovery',
      'Network Infrastructure',
      'Application Security',
      'Governance & Awareness',
    ],
  },
] as const;

export const COMPLIANCE_CONTROLS: readonly ComplianceControlDefinition[] = [
  // ============================================================================
  // ISO/IEC 27001:2022 — 18 Controls (Original SoVaEye Summaries)
  // ============================================================================
  {
    frameworkId: 'iso_27001_2022',
    frameworkVersion: '2022',
    controlId: 'A.5.1',
    title: 'Information Security Governance Policies',
    originalSummary:
      'Maintain management-approved security policies reviewed on a planned cadence and communicated to personnel.',
    category: 'Organizational',
    assessmentObjective:
      'Verify formal executive policy approval, version history, and periodic review records.',
    requiredEvidenceTypes: ['manual_policy_review', 'executive_signoff'],
    automationSupport: 'manual_only',
    requiresManualReview: true,
    referenceIdentifiers: ['ISO/IEC 27001:2022 A.5.1'],
  },
  {
    frameworkId: 'iso_27001_2022',
    frameworkVersion: '2022',
    controlId: 'A.5.15',
    title: 'Access Control Governance & Least Privilege',
    originalSummary:
      'Enforce role-based access boundaries across identity platforms, enterprise hosts, and administrative control planes.',
    category: 'Organizational',
    assessmentObjective:
      'Verify least-privilege RBAC enforcement across SoVaEye IAM, identity providers, Kubernetes, and cloud IAM.',
    requiredEvidenceTypes: ['iam_governance_posture', 'identity_assessment', 'access_review_attestation'],
    automationSupport: 'partial_automated_manual_required',
    requiresManualReview: true,
    referenceIdentifiers: ['ISO/IEC 27001:2022 A.5.15'],
  },
  {
    frameworkId: 'iso_27001_2022',
    frameworkVersion: '2022',
    controlId: 'A.5.17',
    title: 'Authentication Information & Credential Hygiene',
    originalSummary:
      'Protect authentication secrets, enforce strong password policies, and prevent plaintext credential exposure.',
    category: 'Organizational',
    assessmentObjective:
      'Confirm strong authentication posture across web applications, Active Directory, Windows/Linux hosts, and IdP controls.',
    requiredEvidenceTypes: ['web_auth_evidence', 'host_identity_evidence'],
    automationSupport: 'partial_automated_manual_required',
    requiresManualReview: true,
    referenceIdentifiers: ['ISO/IEC 27001:2022 A.5.17'],
  },
  {
    frameworkId: 'iso_27001_2022',
    frameworkVersion: '2022',
    controlId: 'A.5.24',
    title: 'Security Disclosure & Incident Preparedness',
    originalSummary:
      'Publish clear vulnerability disclosure contacts and maintain repeatable operational incident reporting channels.',
    category: 'Organizational',
    assessmentObjective:
      'Verify RFC 9116 security.txt posture and documented incident escalation procedures.',
    requiredEvidenceTypes: ['disclosure_policy_evidence', 'incident_runbook_attestation'],
    automationSupport: 'partial_automated_manual_required',
    requiresManualReview: true,
    referenceIdentifiers: ['ISO/IEC 27001:2022 A.5.24'],
  },
  {
    frameworkId: 'iso_27001_2022',
    frameworkVersion: '2022',
    controlId: 'A.6.3',
    title: 'Security Awareness, Education & Training',
    originalSummary:
      'Deliver recurring security awareness training and role-specific instruction to all employees and contractors.',
    category: 'People',
    assessmentObjective:
      'Verify completion metrics and annual curriculum reviews through human-reviewed HR/LMS evidence.',
    requiredEvidenceTypes: ['training_completion_report'],
    automationSupport: 'manual_only',
    requiresManualReview: true,
    referenceIdentifiers: ['ISO/IEC 27001:2022 A.6.3'],
  },
  {
    frameworkId: 'iso_27001_2022',
    frameworkVersion: '2022',
    controlId: 'A.7.1',
    title: 'Physical Security Perimeters & Facility Access',
    originalSummary:
      'Protect data centers and sensitive workspaces with physical entry controls, visitor logs, and barrier monitoring.',
    category: 'Physical',
    assessmentObjective:
      'Confirm physical facility audit records and badge access review attestations (cannot be proven by network scanners).',
    requiredEvidenceTypes: ['physical_site_audit_attestation'],
    automationSupport: 'manual_only',
    requiresManualReview: true,
    referenceIdentifiers: ['ISO/IEC 27001:2022 A.7.1'],
  },
  {
    frameworkId: 'iso_27001_2022',
    frameworkVersion: '2022',
    controlId: 'A.8.2',
    title: 'Privileged Access Rights Restriction',
    originalSummary:
      'Restrict, monitor, and minimize privileged administrative accounts across domain, hypervisor, host, and storage tiers.',
    category: 'Technological',
    assessmentObjective:
      'Evaluate privileged group hygiene, sudoers boundaries, Kubernetes wildcard roles, and cloud admin MFA.',
    requiredEvidenceTypes: ['privileged_access_evidence', 'periodic_privilege_review'],
    automationSupport: 'partial_automated_manual_required',
    requiresManualReview: true,
    referenceIdentifiers: ['ISO/IEC 27001:2022 A.8.2'],
  },
  {
    frameworkId: 'iso_27001_2022',
    frameworkVersion: '2022',
    controlId: 'A.8.5',
    title: 'Secure Authentication & Session Controls',
    originalSummary:
      'Enforce secure session cookies, JWT validation hygiene, MFA, and hardened authentication endpoints.',
    category: 'Technological',
    assessmentObjective:
      'Verify web session/cookie/JWT security checks alongside enterprise MFA and SSO controls.',
    requiredEvidenceTypes: ['web_session_evidence', 'idp_mfa_evidence'],
    automationSupport: 'full_automated',
    requiresManualReview: false,
    referenceIdentifiers: ['ISO/IEC 27001:2022 A.8.5'],
  },
  {
    frameworkId: 'iso_27001_2022',
    frameworkVersion: '2022',
    controlId: 'A.8.7',
    title: 'Malware Defense & Endpoint Protection',
    originalSummary:
      'Maintain active endpoint anti-malware controls, exploit protection, and mandatory access control enforcement.',
    category: 'Technological',
    assessmentObjective:
      'Verify Windows Defender/ASR posture and Linux SELinux/AppArmor enforcement.',
    requiredEvidenceTypes: ['endpoint_protection_evidence'],
    automationSupport: 'partial_automated_manual_required',
    requiresManualReview: false,
    referenceIdentifiers: ['ISO/IEC 27001:2022 A.8.7'],
  },
  {
    frameworkId: 'iso_27001_2022',
    frameworkVersion: '2022',
    controlId: 'A.8.8',
    title: 'Technical Vulnerability & Patch Management',
    originalSummary:
      'Identify exposed application weaknesses and verify timely OS/hypervisor security patching.',
    category: 'Technological',
    assessmentObjective:
      'Review web/API injection and exposure scans alongside host security servicing baselines.',
    requiredEvidenceTypes: ['web_vulnerability_evidence', 'host_patch_evidence'],
    automationSupport: 'partial_automated_manual_required',
    requiresManualReview: true,
    referenceIdentifiers: ['ISO/IEC 27001:2022 A.8.8'],
  },
  {
    frameworkId: 'iso_27001_2022',
    frameworkVersion: '2022',
    controlId: 'A.8.9',
    title: 'System & Application Configuration Hardening',
    originalSummary:
      'Apply repeatable hardened configuration baselines across web servers, hosts, virtualization, and containers.',
    category: 'Technological',
    assessmentObjective:
      'Verify HTTP headers, HTTP methods, SSH/WinRM/kernel hardening, and Kubernetes pod security baselines.',
    requiredEvidenceTypes: ['web_hardening_evidence', 'host_baseline_evidence'],
    automationSupport: 'full_automated',
    requiresManualReview: false,
    referenceIdentifiers: ['ISO/IEC 27001:2022 A.8.9'],
  },
  {
    frameworkId: 'iso_27001_2022',
    frameworkVersion: '2022',
    controlId: 'A.8.12',
    title: 'Sensitive Data Exposure Prevention',
    originalSummary:
      'Prevent unintended leakage of secrets, stack traces, internal files, and public cloud storage objects.',
    category: 'Technological',
    assessmentObjective:
      'Inspect sensitive information exposure scans, path traversal posture, and cloud object storage ACL checks.',
    requiredEvidenceTypes: ['data_leakage_evidence', 'storage_exposure_evidence'],
    automationSupport: 'full_automated',
    requiresManualReview: false,
    referenceIdentifiers: ['ISO/IEC 27001:2022 A.8.12'],
  },
  {
    frameworkId: 'iso_27001_2022',
    frameworkVersion: '2022',
    controlId: 'A.8.13',
    title: 'Information Backup & Recovery Readiness',
    originalSummary:
      'Maintain verified local backups, off-site replication, immutable storage controls, and tested recovery readiness.',
    category: 'Technological',
    assessmentObjective:
      'Verify Stage 9A/9B backup verification/replication telemetry and enterprise backup immutability assessments.',
    requiredEvidenceTypes: ['backup_operational_telemetry', 'storage_immutability_evidence'],
    automationSupport: 'full_automated',
    requiresManualReview: false,
    referenceIdentifiers: ['ISO/IEC 27001:2022 A.8.13'],
  },
  {
    frameworkId: 'iso_27001_2022',
    frameworkVersion: '2022',
    controlId: 'A.8.15',
    title: 'Audit Logging & Tamper-Evident Integrity',
    originalSummary:
      'Record security-relevant events across applications, hosts, and cloud planes with protected append-only integrity.',
    category: 'Technological',
    assessmentObjective:
      'Verify SoVaEye governance hash-chain integrity plus Windows/Linux/Cloud/Network audit logging baselines.',
    requiredEvidenceTypes: ['audit_integrity_telemetry', 'host_cloud_logging_evidence'],
    automationSupport: 'full_automated',
    requiresManualReview: false,
    referenceIdentifiers: ['ISO/IEC 27001:2022 A.8.15'],
  },
  {
    frameworkId: 'iso_27001_2022',
    frameworkVersion: '2022',
    controlId: 'A.8.20',
    title: 'Network Perimeter, Firewall & Segmentation Controls',
    originalSummary:
      'Enforce default-deny network boundaries, restrict management plane exposure, and segment virtualized workloads.',
    category: 'Technological',
    assessmentObjective:
      'Assess firewall rulesets, management plane isolation, host firewalls, vSwitch isolation, and Kubernetes NetworkPolicies.',
    requiredEvidenceTypes: ['network_segmentation_evidence', 'dns_cors_evidence'],
    automationSupport: 'partial_automated_manual_required',
    requiresManualReview: false,
    referenceIdentifiers: ['ISO/IEC 27001:2022 A.8.20'],
  },
  {
    frameworkId: 'iso_27001_2022',
    frameworkVersion: '2022',
    controlId: 'A.8.24',
    title: 'Cryptographic Protection in Transit & At Rest',
    originalSummary:
      'Enforce modern TLS 1.2/1.3 transport encryption, valid PKI certificates, and strong encryption at rest.',
    category: 'Technological',
    assessmentObjective:
      'Verify web TLS posture, VPN/VMware/LDAPS transport cryptography, BitLocker, etcd, and storage encryption.',
    requiredEvidenceTypes: ['tls_crypto_evidence', 'encryption_at_rest_evidence'],
    automationSupport: 'full_automated',
    requiresManualReview: false,
    referenceIdentifiers: ['ISO/IEC 27001:2022 A.8.24'],
  },
  {
    frameworkId: 'iso_27001_2022',
    frameworkVersion: '2022',
    controlId: 'A.8.26',
    title: 'Application & API Input Security Requirements',
    originalSummary:
      'Protect web applications, REST/GraphQL APIs, WebSockets, and file upload handlers against injection and boundary bypass.',
    category: 'Technological',
    assessmentObjective:
      'Evaluate SQLi, XSS, Command Injection, SSRF, API, GraphQL, WebSocket, and File Upload scanner evidence.',
    requiredEvidenceTypes: ['appsec_scanner_evidence'],
    automationSupport: 'full_automated',
    requiresManualReview: false,
    referenceIdentifiers: ['ISO/IEC 27001:2022 A.8.26'],
  },
  {
    frameworkId: 'iso_27001_2022',
    frameworkVersion: '2022',
    controlId: 'A.8.28',
    title: 'Secure Coding & Change Verification Discipline',
    originalSummary:
      'Apply secure engineering standards, code review, and security validation prior to releasing software changes.',
    category: 'Technological',
    assessmentObjective:
      'Combine application security assessment results with manual SDLC/code-review attestation.',
    requiredEvidenceTypes: ['appsec_scanner_evidence', 'sdlc_review_attestation'],
    automationSupport: 'partial_automated_manual_required',
    requiresManualReview: true,
    referenceIdentifiers: ['ISO/IEC 27001:2022 A.8.28'],
  },

  // ============================================================================
  // NIST Cybersecurity Framework (CSF) 2.0 — 16 Controls (Public Domain + Attribution)
  // ============================================================================
  {
    frameworkId: 'nist_csf_2_0',
    frameworkVersion: '2.0',
    controlId: 'GV.OC-01',
    title: 'Organizational Mission & Stakeholder Context',
    originalSummary:
      'Align cybersecurity risk decisions with organizational mission, regulatory obligations, and stakeholder expectations.',
    category: 'Govern',
    subcategory: 'GV.OC',
    assessmentObjective:
      'Verify documented governance charter and legal/regulatory applicability register via manual review.',
    requiredEvidenceTypes: ['governance_charter_attestation'],
    automationSupport: 'manual_only',
    requiresManualReview: true,
    referenceIdentifiers: ['NIST CSF 2.0 GV.OC-01'],
  },
  {
    frameworkId: 'nist_csf_2_0',
    frameworkVersion: '2.0',
    controlId: 'GV.RM-01',
    title: 'Risk Management Strategy & Exception Governance',
    originalSummary:
      'Establish risk tolerance thresholds and enforce formal approval, expiration, and review of accepted risks.',
    category: 'Govern',
    subcategory: 'GV.RM',
    assessmentObjective:
      'Verify formal risk acceptance governance records, separation of duties, and documented risk appetite.',
    requiredEvidenceTypes: ['governance_audit_telemetry', 'risk_policy_attestation'],
    automationSupport: 'partial_automated_manual_required',
    requiresManualReview: true,
    referenceIdentifiers: ['NIST CSF 2.0 GV.RM-01'],
  },
  {
    frameworkId: 'nist_csf_2_0',
    frameworkVersion: '2.0',
    controlId: 'GV.OV-01',
    title: 'Cybersecurity Oversight & Audit Verification',
    originalSummary:
      'Review security governance outcomes using verifiable audit trails and periodic compliance evaluations.',
    category: 'Govern',
    subcategory: 'GV.OV',
    assessmentObjective:
      'Verify unbroken governance audit trail integrity and executive review cadence.',
    requiredEvidenceTypes: ['audit_integrity_telemetry', 'oversight_review_attestation'],
    automationSupport: 'partial_automated_manual_required',
    requiresManualReview: true,
    referenceIdentifiers: ['NIST CSF 2.0 GV.OV-01'],
  },
  {
    frameworkId: 'nist_csf_2_0',
    frameworkVersion: '2.0',
    controlId: 'ID.AM-01',
    title: 'Hardware, Host & Service Asset Inventory',
    originalSummary:
      'Maintain accurate inventories of managed systems, exposed web/API surfaces, and network services.',
    category: 'Identify',
    subcategory: 'ID.AM',
    assessmentObjective:
      'Combine discovered service/endpoint inventories with manual CMDB reconciliation attestation.',
    requiredEvidenceTypes: ['surface_inventory_evidence', 'cmdb_reconciliation_attestation'],
    automationSupport: 'partial_automated_manual_required',
    requiresManualReview: true,
    referenceIdentifiers: ['NIST CSF 2.0 ID.AM-01'],
  },
  {
    frameworkId: 'nist_csf_2_0',
    frameworkVersion: '2.0',
    controlId: 'ID.RA-01',
    title: 'Vulnerability Identification & Exposure Assessment',
    originalSummary:
      'Continuously identify and record technical vulnerabilities across web applications, APIs, and infrastructure.',
    category: 'Identify',
    subcategory: 'ID.RA',
    assessmentObjective:
      'Verify recent defensive web/API vulnerability scans and infrastructure configuration assessments.',
    requiredEvidenceTypes: ['web_vulnerability_evidence', 'host_patch_evidence'],
    automationSupport: 'full_automated',
    requiresManualReview: false,
    referenceIdentifiers: ['NIST CSF 2.0 ID.RA-01'],
  },
  {
    frameworkId: 'nist_csf_2_0',
    frameworkVersion: '2.0',
    controlId: 'PR.AA-01',
    title: 'Identity & Credential Lifecycle Management',
    originalSummary:
      'Manage user, service, and privileged identities with strong credential policies and stale account cleanup.',
    category: 'Protect',
    subcategory: 'PR.AA',
    assessmentObjective:
      'Verify IAM governance posture, AD password/stale account hygiene, and host authentication policies.',
    requiredEvidenceTypes: ['iam_governance_posture', 'identity_assessment'],
    automationSupport: 'full_automated',
    requiresManualReview: false,
    referenceIdentifiers: ['NIST CSF 2.0 PR.AA-01'],
  },
  {
    frameworkId: 'nist_csf_2_0',
    frameworkVersion: '2.0',
    controlId: 'PR.AA-03',
    title: 'Strong Authentication & Session Verification',
    originalSummary:
      'Require strong authentication, MFA, and tamper-resistant session handling for users and APIs.',
    category: 'Protect',
    subcategory: 'PR.AA',
    assessmentObjective:
      'Verify web auth/cookie/JWT security scanners, IdP MFA, and RDP/WinRM/SSH authentication controls.',
    requiredEvidenceTypes: ['web_session_evidence', 'idp_mfa_evidence'],
    automationSupport: 'full_automated',
    requiresManualReview: false,
    referenceIdentifiers: ['NIST CSF 2.0 PR.AA-03'],
  },
  {
    frameworkId: 'nist_csf_2_0',
    frameworkVersion: '2.0',
    controlId: 'PR.AA-05',
    title: 'Least-Privilege Access Permissions & Separation',
    originalSummary:
      'Enforce least privilege and separation of duties across RBAC roles, Tier-0 groups, sudoers, and Kubernetes.',
    category: 'Protect',
    subcategory: 'PR.AA',
    assessmentObjective:
      'Verify SoVaEye RBAC least-privilege posture, AD Tier-0 hygiene, Linux sudoers, and Kubernetes RBAC.',
    requiredEvidenceTypes: ['iam_governance_posture', 'privileged_access_evidence'],
    automationSupport: 'full_automated',
    requiresManualReview: false,
    referenceIdentifiers: ['NIST CSF 2.0 PR.AA-05'],
  },
  {
    frameworkId: 'nist_csf_2_0',
    frameworkVersion: '2.0',
    controlId: 'PR.DS-01',
    title: 'Data-at-Rest Protection & Storage Security',
    originalSummary:
      'Encrypt sensitive stored data and eliminate unauthorized public or anonymous storage access.',
    category: 'Protect',
    subcategory: 'PR.DS',
    assessmentObjective:
      'Verify BitLocker, etcd secrets encryption, storage encryption, and cloud/NAS access controls.',
    requiredEvidenceTypes: ['encryption_at_rest_evidence', 'storage_exposure_evidence'],
    automationSupport: 'full_automated',
    requiresManualReview: false,
    referenceIdentifiers: ['NIST CSF 2.0 PR.DS-01'],
  },
  {
    frameworkId: 'nist_csf_2_0',
    frameworkVersion: '2.0',
    controlId: 'PR.DS-02',
    title: 'Data-in-Transit Cryptographic Protection',
    originalSummary:
      'Protect network and application communications with modern TLS, valid certificates, and authenticated protocols.',
    category: 'Protect',
    subcategory: 'PR.DS',
    assessmentObjective:
      'Verify TLS certificate scanner, HTTP security headers (HSTS), VPN IPsec/TLS, SMB signing, and LDAPS.',
    requiredEvidenceTypes: ['tls_crypto_evidence', 'web_hardening_evidence'],
    automationSupport: 'full_automated',
    requiresManualReview: false,
    referenceIdentifiers: ['NIST CSF 2.0 PR.DS-02'],
  },
  {
    frameworkId: 'nist_csf_2_0',
    frameworkVersion: '2.0',
    controlId: 'PR.PS-01',
    title: 'Platform & Software Configuration Hardening',
    originalSummary:
      'Establish and verify secure configuration baselines for web endpoints, operating systems, and containers.',
    category: 'Protect',
    subcategory: 'PR.PS',
    assessmentObjective:
      'Verify HTTP headers/CORS/methods, host kernel/firewall/service hardening, and Kubernetes admission controls.',
    requiredEvidenceTypes: ['web_hardening_evidence', 'host_baseline_evidence'],
    automationSupport: 'full_automated',
    requiresManualReview: false,
    referenceIdentifiers: ['NIST CSF 2.0 PR.PS-01'],
  },
  {
    frameworkId: 'nist_csf_2_0',
    frameworkVersion: '2.0',
    controlId: 'PR.PS-04',
    title: 'Audit Log Generation & Protection',
    originalSummary:
      'Generate, retain, and protect security audit records across applications, endpoints, and cloud platforms.',
    category: 'Protect',
    subcategory: 'PR.PS',
    assessmentObjective:
      'Verify tamper-evident SoVaEye audit hash chain alongside Windows/Linux/Cloud/Network logging evidence.',
    requiredEvidenceTypes: ['audit_integrity_telemetry', 'host_cloud_logging_evidence'],
    automationSupport: 'full_automated',
    requiresManualReview: false,
    referenceIdentifiers: ['NIST CSF 2.0 PR.PS-04'],
  },
  {
    frameworkId: 'nist_csf_2_0',
    frameworkVersion: '2.0',
    controlId: 'PR.IR-01',
    title: 'Network & Architectural Resilience Protection',
    originalSummary:
      'Isolate networks, enforce firewall boundaries, and harden management planes against unauthorized reachability.',
    category: 'Protect',
    subcategory: 'PR.IR',
    assessmentObjective:
      'Evaluate firewall policy rules, management plane isolation, SSRF posture, and Kubernetes NetworkPolicies.',
    requiredEvidenceTypes: ['network_segmentation_evidence', 'appsec_scanner_evidence'],
    automationSupport: 'full_automated',
    requiresManualReview: false,
    referenceIdentifiers: ['NIST CSF 2.0 PR.IR-01'],
  },
  {
    frameworkId: 'nist_csf_2_0',
    frameworkVersion: '2.0',
    controlId: 'DE.CM-01',
    title: 'Continuous Operational & Security Monitoring',
    originalSummary:
      'Monitor networks, security services, background workers, and alerting pipelines for anomalies and failures.',
    category: 'Detect',
    subcategory: 'DE.CM',
    assessmentObjective:
      'Verify operational monitoring health, alerting posture, and host/cloud audit trail telemetry.',
    requiredEvidenceTypes: ['operational_monitoring_telemetry', 'host_cloud_logging_evidence'],
    automationSupport: 'partial_automated_manual_required',
    requiresManualReview: true,
    referenceIdentifiers: ['NIST CSF 2.0 DE.CM-01'],
  },
  {
    frameworkId: 'nist_csf_2_0',
    frameworkVersion: '2.0',
    controlId: 'RS.MA-01',
    title: 'Incident Management & Escalation Execution',
    originalSummary:
      'Execute documented incident response procedures, escalation workflows, and stakeholder notifications.',
    category: 'Respond',
    subcategory: 'RS.MA',
    assessmentObjective:
      'Verify human-reviewed incident response plan drills and disclosure contact readiness.',
    requiredEvidenceTypes: ['incident_drill_attestation', 'disclosure_policy_evidence'],
    automationSupport: 'partial_automated_manual_required',
    requiresManualReview: true,
    referenceIdentifiers: ['NIST CSF 2.0 RS.MA-01'],
  },
  {
    frameworkId: 'nist_csf_2_0',
    frameworkVersion: '2.0',
    controlId: 'RC.RP-01',
    title: 'Backup Integrity & Disaster Recovery Execution',
    originalSummary:
      'Maintain verified, replicated, and recoverable backups to restore critical systems within RPO/RTO targets.',
    category: 'Recover',
    subcategory: 'RC.RP',
    assessmentObjective:
      'Verify local backup freshness/verification, off-site replication verification, and immutable backup posture.',
    requiredEvidenceTypes: ['backup_operational_telemetry', 'storage_immutability_evidence'],
    automationSupport: 'full_automated',
    requiresManualReview: false,
    referenceIdentifiers: ['NIST CSF 2.0 RC.RP-01'],
  },

  // ============================================================================
  // CIS Critical Security Controls v8.1 — 16 Controls (Original SoVaEye Summaries)
  // ============================================================================
  {
    frameworkId: 'cis_controls_v8_1',
    frameworkVersion: '8.1',
    controlId: 'CIS-3.10',
    title: 'Encrypt Sensitive Data in Transit',
    originalSummary:
      'Protect sensitive communications over networks using modern TLS and strong cryptographic protocols.',
    category: 'Data Protection',
    implementationGroup: 'IG2',
    assessmentObjective:
      'Verify TLS certificates, HSTS headers, WebSocket TLS, VPN cryptography, and LDAPS/SMB encryption.',
    requiredEvidenceTypes: ['tls_crypto_evidence'],
    automationSupport: 'full_automated',
    requiresManualReview: false,
    referenceIdentifiers: ['CIS Controls v8.1 Safeguard 3.10'],
  },
  {
    frameworkId: 'cis_controls_v8_1',
    frameworkVersion: '8.1',
    controlId: 'CIS-3.11',
    title: 'Encrypt Sensitive Data at Rest',
    originalSummary:
      'Enforce strong disk, storage array, database, and cluster secret encryption at rest.',
    category: 'Data Protection',
    implementationGroup: 'IG2',
    assessmentObjective:
      'Verify BitLocker encryption, Kubernetes etcd encryption, cloud object encryption, and backup storage encryption.',
    requiredEvidenceTypes: ['encryption_at_rest_evidence'],
    automationSupport: 'full_automated',
    requiresManualReview: false,
    referenceIdentifiers: ['CIS Controls v8.1 Safeguard 3.11'],
  },
  {
    frameworkId: 'cis_controls_v8_1',
    frameworkVersion: '8.1',
    controlId: 'CIS-4.1',
    title: 'Establish & Maintain Secure Configuration Baselines',
    originalSummary:
      'Apply and verify hardened configurations across operating systems, web services, and virtualization hosts.',
    category: 'Secure Configuration',
    implementationGroup: 'IG1',
    assessmentObjective:
      'Assess HTTP headers, Windows/Linux hardening, VMware ESXi lockdown, and Kubernetes pod security.',
    requiredEvidenceTypes: ['web_hardening_evidence', 'host_baseline_evidence'],
    automationSupport: 'full_automated',
    requiresManualReview: false,
    referenceIdentifiers: ['CIS Controls v8.1 Safeguard 4.1'],
  },
  {
    frameworkId: 'cis_controls_v8_1',
    frameworkVersion: '8.1',
    controlId: 'CIS-4.5',
    title: 'Host-Based Firewall Enforcement',
    originalSummary:
      'Enable and enforce default-deny inbound host firewalls across enterprise servers and endpoints.',
    category: 'Secure Configuration',
    implementationGroup: 'IG1',
    assessmentObjective:
      'Verify Windows Defender Firewall profiles and Linux host firewall (nftables/firewalld/UFW) posture.',
    requiredEvidenceTypes: ['host_firewall_evidence'],
    automationSupport: 'full_automated',
    requiresManualReview: false,
    referenceIdentifiers: ['CIS Controls v8.1 Safeguard 4.5'],
  },
  {
    frameworkId: 'cis_controls_v8_1',
    frameworkVersion: '8.1',
    controlId: 'CIS-4.8',
    title: 'Restrict Unnecessary Services & Protocols',
    originalSummary:
      'Disable insecure or unnecessary network protocols, HTTP methods, and exposed management services.',
    category: 'Secure Configuration',
    implementationGroup: 'IG2',
    assessmentObjective:
      'Verify HTTP methods restrictions, SMBv1 removal, SNMPv1/v2c deprecation, and systemd/ESXi shell minimization.',
    requiredEvidenceTypes: ['protocol_hardening_evidence'],
    automationSupport: 'full_automated',
    requiresManualReview: false,
    referenceIdentifiers: ['CIS Controls v8.1 Safeguard 4.8'],
  },
  {
    frameworkId: 'cis_controls_v8_1',
    frameworkVersion: '8.1',
    controlId: 'CIS-5.2',
    title: 'Strong Unique Passwords & Lockout Enforcement',
    originalSummary:
      'Enforce strong password complexity, minimum length, hashing, and account lockout policies.',
    category: 'Account & Access Control',
    implementationGroup: 'IG1',
    assessmentObjective:
      'Verify Windows/Linux/AD password & lockout baselines alongside web authentication posture.',
    requiredEvidenceTypes: ['identity_assessment', 'web_auth_evidence'],
    automationSupport: 'full_automated',
    requiresManualReview: false,
    referenceIdentifiers: ['CIS Controls v8.1 Safeguard 5.2'],
  },
  {
    frameworkId: 'cis_controls_v8_1',
    frameworkVersion: '8.1',
    controlId: 'CIS-5.4',
    title: 'Restrict & Isolate Administrator Privileges',
    originalSummary:
      'Separate privileged administrative accounts and minimize broad administrative group memberships.',
    category: 'Account & Access Control',
    implementationGroup: 'IG1',
    assessmentObjective:
      'Audit AD Tier-0 groups, Linux sudoers, Kubernetes RBAC wildcards, cloud IAM admins, and SoVaEye RBAC.',
    requiredEvidenceTypes: ['privileged_access_evidence', 'iam_governance_posture'],
    automationSupport: 'full_automated',
    requiresManualReview: false,
    referenceIdentifiers: ['CIS Controls v8.1 Safeguard 5.4'],
  },
  {
    frameworkId: 'cis_controls_v8_1',
    frameworkVersion: '8.1',
    controlId: 'CIS-6.3',
    title: 'Require Multi-Factor Authentication for Remote & Admin Access',
    originalSummary:
      'Enforce MFA for external-facing applications, cloud consoles, identity providers, and backup admin planes.',
    category: 'Account & Access Control',
    implementationGroup: 'IG1',
    assessmentObjective:
      'Verify IdP MFA/Conditional Access, Cloud IAM root/admin MFA, M365 posture, and Storage Admin MFA.',
    requiredEvidenceTypes: ['idp_mfa_evidence', 'web_session_evidence'],
    automationSupport: 'partial_automated_manual_required',
    requiresManualReview: true,
    referenceIdentifiers: ['CIS Controls v8.1 Safeguard 6.3'],
  },
  {
    frameworkId: 'cis_controls_v8_1',
    frameworkVersion: '8.1',
    controlId: 'CIS-7.3',
    title: 'Automated OS & Platform Security Patching',
    originalSummary:
      'Maintain current security updates across operating systems and hypervisors on a defined SLA cadence.',
    category: 'Vulnerability Management',
    implementationGroup: 'IG1',
    assessmentObjective:
      'Review Windows, Linux, and VMware patch compliance modules plus patch SLA attestation.',
    requiredEvidenceTypes: ['host_patch_evidence'],
    automationSupport: 'partial_automated_manual_required',
    requiresManualReview: false,
    referenceIdentifiers: ['CIS Controls v8.1 Safeguard 7.3'],
  },
  {
    frameworkId: 'cis_controls_v8_1',
    frameworkVersion: '8.1',
    controlId: 'CIS-8.2',
    title: 'Collect & Protect Security Audit Logs',
    originalSummary:
      'Enable comprehensive security audit logging across hosts, cloud trails, network devices, and SoVaEye.',
    category: 'Audit Log Management',
    implementationGroup: 'IG1',
    assessmentObjective:
      'Verify governance audit hash-chain integrity plus Windows Event Log, Linux auditd, Cloud trails, and syslog baselines.',
    requiredEvidenceTypes: ['audit_integrity_telemetry', 'host_cloud_logging_evidence'],
    automationSupport: 'full_automated',
    requiresManualReview: false,
    referenceIdentifiers: ['CIS Controls v8.1 Safeguard 8.2'],
  },
  {
    frameworkId: 'cis_controls_v8_1',
    frameworkVersion: '8.1',
    controlId: 'CIS-10.1',
    title: 'Deploy & Maintain Anti-Malware Defenses',
    originalSummary:
      'Operate actively updated endpoint anti-malware protection with tamper resistance enabled.',
    category: 'Malware & Endpoint Defense',
    implementationGroup: 'IG1',
    assessmentObjective:
      'Verify Microsoft Defender real-time/tamper protection and ASR ruleset configuration.',
    requiredEvidenceTypes: ['endpoint_protection_evidence'],
    automationSupport: 'partial_automated_manual_required',
    requiresManualReview: false,
    referenceIdentifiers: ['CIS Controls v8.1 Safeguard 10.1'],
  },
  {
    frameworkId: 'cis_controls_v8_1',
    frameworkVersion: '8.1',
    controlId: 'CIS-11.2',
    title: 'Automated & Verified Data Backups',
    originalSummary:
      'Perform scheduled automated backups and verify backup integrity and freshness against RPO targets.',
    category: 'Data Recovery',
    implementationGroup: 'IG1',
    assessmentObjective:
      'Verify Stage 9A/9B automated scheduler status, backup verification checksums, and RPO freshness.',
    requiredEvidenceTypes: ['backup_operational_telemetry'],
    automationSupport: 'full_automated',
    requiresManualReview: false,
    referenceIdentifiers: ['CIS Controls v8.1 Safeguard 11.2'],
  },
  {
    frameworkId: 'cis_controls_v8_1',
    frameworkVersion: '8.1',
    controlId: 'CIS-11.4',
    title: 'Isolated, Replicated & Immutable Recovery Copies',
    originalSummary:
      'Maintain off-site replicated and immutable backup copies protected against ransomware deletion.',
    category: 'Data Recovery',
    implementationGroup: 'IG1',
    assessmentObjective:
      'Verify Stage 9B off-site replication verification and enterprise storage backup immutability/WORM posture.',
    requiredEvidenceTypes: ['remote_replication_telemetry', 'storage_immutability_evidence'],
    automationSupport: 'full_automated',
    requiresManualReview: false,
    referenceIdentifiers: ['CIS Controls v8.1 Safeguard 11.4'],
  },
  {
    frameworkId: 'cis_controls_v8_1',
    frameworkVersion: '8.1',
    controlId: 'CIS-12.2',
    title: 'Secure Network Architecture & Boundary Filtering',
    originalSummary:
      'Eliminate overly permissive any-any firewall rules, isolate management planes, and enforce L2/L3 segmentation.',
    category: 'Network Infrastructure',
    implementationGroup: 'IG2',
    assessmentObjective:
      'Review network firewall policies, management plane exposure, routing authentication, and cloud security groups.',
    requiredEvidenceTypes: ['network_segmentation_evidence'],
    automationSupport: 'full_automated',
    requiresManualReview: false,
    referenceIdentifiers: ['CIS Controls v8.1 Safeguard 12.2'],
  },
  {
    frameworkId: 'cis_controls_v8_1',
    frameworkVersion: '8.1',
    controlId: 'CIS-16.11',
    title: 'Web Application & API Security Validation',
    originalSummary:
      'Validate web applications and APIs against injection, XSS, SSRF, broken auth, CORS, and upload flaws.',
    category: 'Application Security',
    implementationGroup: 'IG2',
    assessmentObjective:
      'Evaluate evidence across SoVaEye Web & API security scanners (SQLi, XSS, CMDi, SSRF, API, GraphQL, Upload, CORS).',
    requiredEvidenceTypes: ['appsec_scanner_evidence'],
    automationSupport: 'full_automated',
    requiresManualReview: false,
    referenceIdentifiers: ['CIS Controls v8.1 Safeguard 16.11'],
  },
  {
    frameworkId: 'cis_controls_v8_1',
    frameworkVersion: '8.1',
    controlId: 'CIS-14.1',
    title: 'Security Awareness & Skills Program',
    originalSummary:
      'Operate a structured enterprise security awareness program reviewed annually for workforce roles.',
    category: 'Governance & Awareness',
    implementationGroup: 'IG1',
    assessmentObjective:
      'Verify training completion records and curriculum review attestations via manual assessment.',
    requiredEvidenceTypes: ['training_completion_report'],
    automationSupport: 'manual_only',
    requiresManualReview: true,
    referenceIdentifiers: ['CIS Controls v8.1 Safeguard 14.1'],
  },
] as const;

export function getFrameworkById(
  id: ComplianceFrameworkId
): ComplianceFrameworkDefinition | undefined {
  return COMPLIANCE_FRAMEWORKS.find((f) => f.id === id);
}

export function getControlsByFramework(
  frameworkId: ComplianceFrameworkId
): ComplianceControlDefinition[] {
  return COMPLIANCE_CONTROLS.filter((c) => c.frameworkId === frameworkId);
}

export function getControlDefinition(
  frameworkId: ComplianceFrameworkId,
  controlId: string
): ComplianceControlDefinition | undefined {
  return COMPLIANCE_CONTROLS.find(
    (c) => c.frameworkId === frameworkId && c.controlId === controlId
  );
}
