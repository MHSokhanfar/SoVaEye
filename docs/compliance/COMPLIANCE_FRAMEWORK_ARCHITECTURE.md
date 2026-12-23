# Compliance Framework Architecture

## 1. Versioned Framework Catalog

SoVaEye maintains a deterministic, versioned compliance framework catalog in `src/compliance/frameworkCatalog.ts` covering three enterprise standards (50 total controls):

| Framework ID | Name | Version | Controls | Licensing Status |
| --- | --- | --- | --- | --- |
| `iso_27001_2022` | ISO/IEC 27001:2022 (Annex A Controls) | `2022` | 18 | `identifiers_and_original_summaries_only` |
| `nist_csf_2_0` | NIST Cybersecurity Framework (CSF) 2.0 | `2.0` | 16 | `us_public_domain_with_attribution` |
| `cis_controls_v8_1` | CIS Critical Security Controls v8.1 | `8.1` | 16 | `identifiers_and_original_summaries_only` |

### Licensing & Copyright Compliance

- **ISO/IEC 27001:2022**: Copyrighted by ISO/IEC. SoVaEye stores only official Annex A control identifiers (e.g., `A.8.15`), theme classifications, and 100% original SoVaEye-authored assessment summaries. Zero verbatim ISO standard prose is redistributed.
- **NIST CSF 2.0**: U.S. Federal Government publication in the public domain within the United States (NIST CSWP 29, Feb 2024). Attribution is explicitly retained in catalog metadata and all exported reports.
- **CIS Controls v8.1**: Full safeguard text is licensed under CC BY-NC-ND 4.0 by the Center for Internet Security. SoVaEye stores only official safeguard identifiers (e.g., `CIS-8.2`), Implementation Group tags (`IG1`/`IG2`/`IG3`), and original SoVaEye assessment summaries.

## 2. Control Automation Classification

Every control explicitly declares its `automationSupport` level so SoVaEye never overstates automated scanner coverage:

- **`full_automated`**: All primary verification objectives can be established by direct automated SoVaEye scanners, enterprise assessment modules, or live operational telemetry (e.g., `CIS-11.2`, `ISO A.8.26`, `NIST PR.DS-02`).
- **`partial_automated_manual_required`**: Technical scanners or operational signals provide partial/direct evidence, **but** human governance attestation is still required before the control can reach `compliant` (e.g., `ISO A.5.15`, `ISO A.8.15`, `NIST DE.CM-01`, `CIS-6.3`).
- **`manual_only`**: Organizational, people, or physical controls that cannot be verified by automated software scanners (e.g., `ISO A.5.1`, `ISO A.6.3`, `ISO A.7.1`, `NIST GV.OC-01`, `CIS-14.1`).

## 3. Deterministic Evaluation Engine (`src/compliance/evaluationEngine.ts`)

Compliance determinations are **100% deterministic and rule-based**. AI/LLM providers never author compliance pass/fail decisions.

### Six Supported Control Outcomes

1. **`compliant`**: All required direct technical evidence and (where applicable) manual governance attestations passed within the configured freshness window, with zero failing authoritative evidence.
2. **`partially_compliant`**: Some automated technical checks passed, but mandatory manual attestation is missing, only partial/supporting evidence was collected, or some direct mapped sources remain uncollected.
3. **`non_compliant`**: One or more fresh authoritative technical or manual evidence items failed. **Active risk acceptances are displayed alongside the control and NEVER silently convert a failed control to `compliant`.**
4. **`insufficient_evidence`**: Evidence exists but is stale (exceeds `evidenceFreshnessMaxDays` or expired), inconclusive, errored, or derived solely from synthetic simulation runs (`simulated_non_authoritative`).
5. **`not_assessed`**: Zero automated, operational, or manual evidence exists for the control in the evaluated scope.
6. **`not_applicable`**: Fresh manual governance attestation explicitly marks the control `not_applicable` with zero failing technical evidence.

## 4. Transparent Scoring Formulas

Every evaluation snapshot and report prints exact scoring definitions:

- **Evidence Coverage %**:
  `(compliant + partially_compliant + non_compliant) / (total_controls - not_applicable) * 100`
- **Strict Compliance %**:
  `compliant / (total_controls - not_applicable) * 100`
  *(Controls in `partially_compliant`, `insufficient_evidence`, `not_assessed`, and risk-accepted `non_compliant` states contribute 0% toward strict compliance.)*

## 5. Non-Certification Boundary

SoVaEye compliance evaluations measure evidence-backed security posture against mapped technical telemetry and human attestations. They do **not** constitute accredited regulatory certification (e.g., ISO 27001 certification) or an independent external audit opinion.
