import type { ExecutableAssessmentModule } from '../types.ts';
import { adDomainPasswordFgppModule } from './domainPasswordFgppModule.ts';
import { adPrivilegedGroupHygieneModule } from './privilegedGroupHygieneModule.ts';
import { adKerberosDelegationPostureModule } from './kerberosDelegationPostureModule.ts';
import { adKerberoastingAsrepExposureModule } from './kerberoastingAsrepExposureModule.ts';
import { adLdapSigningChannelBindingModule } from './ldapSigningChannelBindingModule.ts';
import { adcsCertificateTemplatesModule } from './adcsCertificateTemplatesModule.ts';
import { adGpoPermissionsSysvolModule } from './gpoPermissionsSysvolModule.ts';
import { adTrustSidFilteringModule } from './trustSidFilteringModule.ts';
import { adStaleAccountsKrbtgtModule } from './staleAccountsKrbtgtModule.ts';
import { idpSsoMfaConditionalAccessModule } from './idpSsoMfaConditionalAccessModule.ts';

export const IMPLEMENTED_AD_MODULES: ReadonlyMap<string, ExecutableAssessmentModule> = new Map([
  [adDomainPasswordFgppModule.id, adDomainPasswordFgppModule],
  [adPrivilegedGroupHygieneModule.id, adPrivilegedGroupHygieneModule],
  [adKerberosDelegationPostureModule.id, adKerberosDelegationPostureModule],
  [adKerberoastingAsrepExposureModule.id, adKerberoastingAsrepExposureModule],
  [adLdapSigningChannelBindingModule.id, adLdapSigningChannelBindingModule],
  [adcsCertificateTemplatesModule.id, adcsCertificateTemplatesModule],
  [adGpoPermissionsSysvolModule.id, adGpoPermissionsSysvolModule],
  [adTrustSidFilteringModule.id, adTrustSidFilteringModule],
  [adStaleAccountsKrbtgtModule.id, adStaleAccountsKrbtgtModule],
  [idpSsoMfaConditionalAccessModule.id, idpSsoMfaConditionalAccessModule],
]);

export {
  adDomainPasswordFgppModule,
  adPrivilegedGroupHygieneModule,
  adKerberosDelegationPostureModule,
  adKerberoastingAsrepExposureModule,
  adLdapSigningChannelBindingModule,
  adcsCertificateTemplatesModule,
  adGpoPermissionsSysvolModule,
  adTrustSidFilteringModule,
  adStaleAccountsKrbtgtModule,
  idpSsoMfaConditionalAccessModule,
};
export * from './bundleSchema.ts';
export * from './idpBundleSchema.ts';
