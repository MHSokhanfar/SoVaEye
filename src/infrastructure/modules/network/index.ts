import type { ExecutableAssessmentModule } from '../types.ts';
import { netMgmtPlaneExposureModule } from './mgmtPlaneExposureModule.ts';
import { netFirewallAnyAnyRulesModule } from './firewallAnyAnyRulesModule.ts';
import { netAaaTacacsRadiusModule } from './aaaTacacsRadiusModule.ts';
import { netSyslogNtpConfigDriftModule } from './syslogNtpConfigDriftModule.ts';
import { netSnmpHardeningModule } from './snmpHardeningModule.ts';
import { netVpnIpsecTlsCryptoModule } from './vpnIpsecTlsCryptoModule.ts';
import { netRoutingProtocolAuthModule } from './routingProtocolAuthModule.ts';
import { netL2SwitchportHardeningModule } from './l2SwitchportHardeningModule.ts';

export const IMPLEMENTED_NETWORK_MODULES: ReadonlyMap<string, ExecutableAssessmentModule> =
  new Map([
    [netMgmtPlaneExposureModule.id, netMgmtPlaneExposureModule],
    [netFirewallAnyAnyRulesModule.id, netFirewallAnyAnyRulesModule],
    [netAaaTacacsRadiusModule.id, netAaaTacacsRadiusModule],
    [netSyslogNtpConfigDriftModule.id, netSyslogNtpConfigDriftModule],
    [netSnmpHardeningModule.id, netSnmpHardeningModule],
    [netVpnIpsecTlsCryptoModule.id, netVpnIpsecTlsCryptoModule],
    [netRoutingProtocolAuthModule.id, netRoutingProtocolAuthModule],
    [netL2SwitchportHardeningModule.id, netL2SwitchportHardeningModule],
  ]);

export {
  netMgmtPlaneExposureModule,
  netFirewallAnyAnyRulesModule,
  netAaaTacacsRadiusModule,
  netSyslogNtpConfigDriftModule,
  netSnmpHardeningModule,
  netVpnIpsecTlsCryptoModule,
  netRoutingProtocolAuthModule,
  netL2SwitchportHardeningModule,
};
export * from './bundleSchema.ts';
export * from './mgmtPlaneExposureModule.ts';
export * from './firewallAnyAnyRulesModule.ts';
export * from './aaaTacacsRadiusModule.ts';
export * from './syslogNtpConfigDriftModule.ts';
export * from './snmpHardeningModule.ts';
export * from './vpnIpsecTlsCryptoModule.ts';
export * from './routingProtocolAuthModule.ts';
export * from './l2SwitchportHardeningModule.ts';
