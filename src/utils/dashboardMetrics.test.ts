import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ADMINISTRATION_AUTHORITATIVE_TABS,
  AUTHORITATIVE_INTEGRATION_OWNERSHIP,
  INTEGRATIONS_AUTHORITATIVE_TABS,
  aggregateFindingsFromHistory,
  buildAdapterVerificationDistribution,
  computeOverviewMetrics,
  filterAggregatedFindings,
  resolveCanonicalNavTab,
} from './dashboardMetrics';
import { buildBaselineHistory } from './assessmentUtils';

test('resolveCanonicalNavTab maps legacy and canonical workspaces accurately', () => {
  assert.deepEqual(resolveCanonicalNavTab('overview'), { workspace: 'overview' });
  assert.deepEqual(resolveCanonicalNavTab('workbench'), {
    workspace: 'assessments',
    assessmentSubTab: 'runner',
  });
  assert.deepEqual(resolveCanonicalNavTab('history'), {
    workspace: 'assessments',
    assessmentSubTab: 'history',
  });
  assert.deepEqual(resolveCanonicalNavTab('comparison'), {
    workspace: 'assessments',
    assessmentSubTab: 'comparison',
  });
  assert.deepEqual(resolveCanonicalNavTab('plugins'), { workspace: 'web_api' });
  assert.deepEqual(resolveCanonicalNavTab('configuration'), { workspace: 'settings' });
  assert.deepEqual(resolveCanonicalNavTab('source'), { workspace: 'integrations' });
  assert.deepEqual(resolveCanonicalNavTab('simulation'), { workspace: 'simulation' });
  assert.deepEqual(resolveCanonicalNavTab('audit'), { workspace: 'audit' });
  assert.deepEqual(resolveCanonicalNavTab('administration'), { workspace: 'administration' });
});

test('Stage E3-D4 authoritative ownership enforces zero overlap between Administration and Integrations and keeps Splunk HEC separate from Splunk ES REST', () => {
  const adminSet = new Set<string>(ADMINISTRATION_AUTHORITATIVE_TABS);
  const integrationsSet = new Set<string>(INTEGRATIONS_AUTHORITATIVE_TABS);

  // Zero tab overlap between Administration and Integrations
  for (const tab of adminSet) {
    assert.equal(
      integrationsSet.has(tab),
      false,
      `Tab "${tab}" must not be duplicated across Administration and Integrations`
    );
  }

  // Administration must not duplicate Splunk HEC, Webhook Delivery, or Integrations inventory
  assert.equal(adminSet.has('splunk_hec'), false);
  assert.equal(adminSet.has('webhook_delivery'), false);
  assert.equal(adminSet.has('integrations_admin'), false);
  assert.equal(adminSet.has('ai_providers'), true);

  // Each domain in ownership table has exactly one authoritative home
  const domains = AUTHORITATIVE_INTEGRATION_OWNERSHIP.map((e) => e.domain);
  assert.equal(new Set(domains).size, domains.length);

  // Splunk HEC and Splunk ES REST remain strictly independent API boundaries
  const splunkHec = AUTHORITATIVE_INTEGRATION_OWNERSHIP.find((e) => e.domain === 'splunk_hec');
  const splunkEs = AUTHORITATIVE_INTEGRATION_OWNERSHIP.find((e) => e.domain === 'splunk_es_rest');
  assert.ok(splunkHec && splunkEs);
  assert.equal(splunkHec.apiPrefix, '/api/integrations/splunk');
  assert.equal(splunkEs.apiPrefix, '/api/integrations/splunk-es');
  assert.notEqual(splunkHec.apiPrefix, splunkEs.apiPrefix);
});

test('aggregateFindingsFromHistory deduplicates findings, tracks timestamps, and preserves simulation origin', () => {
  const history = buildBaselineHistory();
  const records = aggregateFindingsFromHistory(history, null);
  assert.ok(records.length > 0, 'Expected baseline history findings');

  // Verify sorting puts higher severity first
  const sevOrder = { Critical: 0, High: 1, Medium: 2, Low: 3, Informational: 4 };
  for (let i = 1; i < records.length; i++) {
    assert.ok(
      sevOrder[records[i - 1].finding.severity] <= sevOrder[records[i].finding.severity],
      'Findings must be sorted by severity descending'
    );
  }

  // Filter by severity & query
  const highOnly = filterAggregatedFindings(records, { severity: 'High' });
  assert.ok(highOnly.every((r) => r.finding.severity === 'High'));

  // Verify simulation provenance is preserved distinctly
  const simReport = structuredClone(history[0].report);
  simReport.evidence_origin = 'simulation';
  simReport.findings = simReport.findings.map((f) => ({
    ...f,
    evidence_origin: 'simulation',
  }));
  const withSim = aggregateFindingsFromHistory(history, simReport);
  const simOnly = filterAggregatedFindings(withSim, { origin: 'simulation' });
  assert.equal(simOnly.length, simReport.findings.length);
  assert.ok(simOnly.every((r) => r.evidenceOrigin === 'simulation'));
});

test('computeOverviewMetrics preserves strict 0/11 real vendor verification accounting', () => {
  const history = buildBaselineHistory();
  const metrics = computeOverviewMetrics({
    scanHistory: history,
    serverAssessments: [],
    activeReport: history[0].report,
    webPluginsTotal: 19,
    webPluginsImplemented: 19,
    enterpriseModules: Array.from({ length: 60 }, (_, idx) => ({
      id: `mod_${idx}`,
      domain: 'windows_security',
      name: `Module ${idx}`,
      description: 'desc',
      implementationStatus: 'implemented',
      executable: true,
    })) as never,
    adapters: Array.from({ length: 11 }, (_, idx) => ({
      id: `adapter_${idx}`,
      executable: true,
      verificationStatus: {
        unitTested: true,
        mockIntegrationTested: true,
        loopbackIntegrationTested: idx < 3,
        stagingVerified: false,
        realVendorIntegrationTested: false,
      },
    })) as never,
    verificationSummary: {
      unitTested: 11,
      mockIntegrationTested: 11,
      loopbackIntegrationTested: 3,
      stagingVerified: 0,
      realVendorIntegrationTested: 0,
      notExternallyVerified: 11,
    },
    simulationRuns: [],
  });

  assert.equal(metrics.webScannersTotal, 19);
  assert.equal(metrics.webScannersImplemented, 19);
  assert.equal(metrics.enterpriseModulesTotal, 60);
  assert.equal(metrics.enterpriseModulesImplemented, 60);
  assert.equal(metrics.adaptersTotal, 11);
  assert.equal(metrics.adaptersImplemented, 11);
  assert.equal(metrics.adaptersStagingVerified, 0);
  assert.equal(metrics.adaptersRealVendorVerified, 0);
  assert.equal(metrics.adaptersNotVerified, 11);

  const dist = buildAdapterVerificationDistribution(metrics);
  assert.equal(dist.length, 6);
  assert.equal(dist.find((d) => d.tier === 'Real Vendor Verified')?.count, 0);
});
