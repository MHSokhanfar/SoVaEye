import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  ASSESSMENT_DOMAINS,
  createDefaultAssessmentModuleRegistry,
} from '../../infrastructure/modules/index.ts';
import {
  buildDomainSummaries,
  computeEnterpriseSummary,
  filterDomainModules,
  getModuleExecutionSummary,
  searchModulesAcrossDomains,
  validateCatalogDomainIntegrity,
} from './domainCatalogUtils.ts';

describe('Domain-oriented Enterprise Assessment catalog utilities', () => {
  const registry = createDefaultAssessmentModuleRegistry();
  const allModules = registry.listModules();
  const statusMetrics = registry.getMetrics();

  it('groups all 60 authoritative catalog modules cleanly across the 8 independent domains with zero duplicates or orphans', () => {
    const integrity = validateCatalogDomainIntegrity(ASSESSMENT_DOMAINS, allModules);
    assert.equal(integrity.valid, true);
    assert.equal(integrity.domainCount, 8);
    assert.equal(integrity.totalModules, 60);
    assert.deepEqual(integrity.duplicateModuleIds, []);
    assert.deepEqual(integrity.orphanModuleIds, []);

    assert.deepEqual(integrity.domainCounts, {
      windows_security: 12,
      linux_security: 10,
      ad_identity: 10,
      vmware_virtualization: 6,
      network_firewall: 8,
      containers_kubernetes: 5,
      cloud_m365: 5,
      storage_backup: 4,
    });
  });

  it('computes accurate Enterprise summary totals and overall implementation percentage directly from catalog metrics', () => {
    const summary = computeEnterpriseSummary(allModules, ASSESSMENT_DOMAINS, statusMetrics);
    assert.equal(summary.domainCount, 8);
    assert.equal(summary.totalCatalogModules, 60);
    assert.equal(summary.implementedModules, 60);
    assert.equal(summary.partialModules, 0);
    assert.equal(summary.plannedModules, 0);
    assert.equal(summary.unsupportedModules, 0);
    assert.equal(summary.overallProgressPercent, 100);
  });

  it('builds 8 independent domain summaries with exact counts and implementation progress', () => {
    const summaries = buildDomainSummaries(ASSESSMENT_DOMAINS, allModules);
    assert.equal(summaries.length, 8);

    const byId = new Map(summaries.map((s) => [s.id, s]));

    assert.equal(byId.get('windows_security')?.total, 12);
    assert.equal(byId.get('windows_security')?.implemented, 12);
    assert.equal(byId.get('windows_security')?.planned, 0);
    assert.equal(byId.get('windows_security')?.progressPercent, 100);
    assert.equal(byId.get('windows_security')?.hasOfflineImplemented, true);
    assert.equal(byId.get('windows_security')?.isPlannedOnly, false);

    assert.equal(byId.get('linux_security')?.total, 10);
    assert.equal(byId.get('linux_security')?.implemented, 10);
    assert.equal(byId.get('linux_security')?.planned, 0);
    assert.equal(byId.get('linux_security')?.progressPercent, 100);

    assert.equal(byId.get('ad_identity')?.total, 10);
    assert.equal(byId.get('ad_identity')?.implemented, 10);
    assert.equal(byId.get('ad_identity')?.planned, 0);
    assert.equal(byId.get('ad_identity')?.progressPercent, 100);

    assert.equal(byId.get('vmware_virtualization')?.total, 6);
    assert.equal(byId.get('vmware_virtualization')?.implemented, 6);
    assert.equal(byId.get('vmware_virtualization')?.planned, 0);
    assert.equal(byId.get('vmware_virtualization')?.progressPercent, 100);

    assert.equal(byId.get('network_firewall')?.total, 8);
    assert.equal(byId.get('network_firewall')?.implemented, 8);
    assert.equal(byId.get('network_firewall')?.planned, 0);
    assert.equal(byId.get('network_firewall')?.progressPercent, 100);
    assert.equal(byId.get('network_firewall')?.executableCount, 8);
    assert.equal(byId.get('network_firewall')?.hasOfflineImplemented, true);
    assert.equal(byId.get('network_firewall')?.isPlannedOnly, false);

    const k8s = byId.get('containers_kubernetes');
    assert.ok(k8s, 'Missing domain containers_kubernetes');
    assert.equal(k8s.total, 5);
    assert.equal(k8s.implemented, 5);
    assert.equal(k8s.planned, 0);
    assert.equal(k8s.progressPercent, 100);
    assert.equal(k8s.executableCount, 5);
    assert.equal(k8s.hasOfflineImplemented, true);
    assert.equal(k8s.isPlannedOnly, false);

    const cloud = byId.get('cloud_m365');
    assert.ok(cloud, 'Missing domain cloud_m365');
    assert.equal(cloud.total, 5);
    assert.equal(cloud.implemented, 5);
    assert.equal(cloud.planned, 0);
    assert.equal(cloud.progressPercent, 100);
    assert.equal(cloud.executableCount, 5);
    assert.equal(cloud.hasOfflineImplemented, true);
    assert.equal(cloud.isPlannedOnly, false);

    const storage = byId.get('storage_backup');
    assert.ok(storage, 'Missing domain storage_backup');
    assert.equal(storage.total, 4);
    assert.equal(storage.implemented, 4);
    assert.equal(storage.planned, 0);
    assert.equal(storage.progressPercent, 100);
    assert.equal(storage.executableCount, 4);
    assert.equal(storage.hasOfflineImplemented, true);
    assert.equal(storage.isPlannedOnly, false);

    // Confirm every module appears exactly once across all domain buckets
    const seen = new Set<string>();
    for (const dom of summaries) {
      for (const mod of dom.modules) {
        assert.equal(mod.domain, dom.id);
        assert.equal(seen.has(mod.id), false, `Duplicate module ${mod.id}`);
        seen.add(mod.id);
      }
    }
    assert.equal(seen.size, 60);
  });

  it('keeps domain-scoped filtering strictly confined to a single domain', () => {
    const summaries = buildDomainSummaries(ASSESSMENT_DOMAINS, allModules);
    const vmware = summaries.find((s) => s.id === 'vmware_virtualization');
    assert.ok(vmware);

    const filtered = filterDomainModules(vmware.modules, {
      query: 'vswitch',
      status: 'implemented',
    });
    assert.equal(filtered.length, 1);
    assert.equal(filtered[0].id, 'vmware_vswitch_network_isolation');
    assert.equal(filtered[0].domain, 'vmware_virtualization');

    const plannedInVmware = filterDomainModules(vmware.modules, {
      query: '',
      status: 'planned',
    });
    assert.equal(plannedInVmware.length, 0);
  });

  it('supports global search and status filtering across domains without returning a flat default list', () => {
    const defaultResults = searchModulesAcrossDomains(allModules, ASSESSMENT_DOMAINS, {
      query: '',
      status: 'all',
    });
    assert.equal(defaultResults.length, 0);

    const kerberosMatches = searchModulesAcrossDomains(allModules, ASSESSMENT_DOMAINS, {
      query: 'kerberos',
      status: 'all',
    });
    assert.ok(kerberosMatches.length >= 1);
    assert.ok(
      kerberosMatches.some(
        (m) => m.module.id === 'ad_kerberos_delegation_posture' && m.domainId === 'ad_identity'
      )
    );

    const plannedOnly = searchModulesAcrossDomains(allModules, ASSESSMENT_DOMAINS, {
      query: '',
      status: 'planned',
    });
    assert.equal(plannedOnly.length, 0);
  });

  it('reports honest execution summaries: offline modules never imply remote execution and planned modules never claim executable', () => {
    for (const mod of allModules) {
      const execSummary = getModuleExecutionSummary(mod);
      if (mod.implementationStatus === 'planned') {
        assert.equal(execSummary.mode, 'planned');
        assert.equal(mod.executable, false);
        assert.match(execSummary.label, /Planned/i);
      } else if (mod.implementationStatus === 'implemented') {
        assert.equal(mod.executable, true);
        assert.equal(execSummary.mode, 'offline_only');
        assert.equal(execSummary.label, 'Offline Evidence');
      }
    }
  });
});
