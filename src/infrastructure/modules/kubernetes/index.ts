import type { ExecutableAssessmentModule } from '../types.ts';
import {
  K8S_APISERVER_CONTROL_PLANE_MODULE_ID,
  k8sApiServerControlPlaneModule,
} from './apiServerControlPlaneModule.ts';
import {
  K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID,
  k8sRbacLeastPrivilegeModule,
} from './rbacLeastPrivilegeModule.ts';
import {
  K8S_POD_SECURITY_ADMISSION_MODULE_ID,
  k8sPodSecurityAdmissionModule,
} from './podSecurityAdmissionModule.ts';
import {
  K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID,
  k8sNetworkPolicySegmentationModule,
} from './networkPolicySegmentationModule.ts';
import {
  K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID,
  k8sEtcdSecretsEncryptionModule,
} from './etcdSecretsEncryptionModule.ts';

export * from './bundleSchema.ts';
export * from './apiServerControlPlaneModule.ts';
export * from './rbacLeastPrivilegeModule.ts';
export * from './podSecurityAdmissionModule.ts';
export * from './networkPolicySegmentationModule.ts';
export * from './etcdSecretsEncryptionModule.ts';

/**
 * Implemented Containers & Kubernetes assessment modules (Stages 8H.1 + 8H.2: 5 of 5 catalog modules).
 * Offline sanitized evidence bundle execution is supported; remote HTTPS REST and agent
 * execution remain strictly planned (HTTP 501).
 */
export const IMPLEMENTED_KUBERNETES_MODULES: ReadonlyMap<string, ExecutableAssessmentModule> =
  new Map<string, ExecutableAssessmentModule>([
    [K8S_APISERVER_CONTROL_PLANE_MODULE_ID, k8sApiServerControlPlaneModule],
    [K8S_RBAC_LEAST_PRIVILEGE_MODULE_ID, k8sRbacLeastPrivilegeModule],
    [K8S_POD_SECURITY_ADMISSION_MODULE_ID, k8sPodSecurityAdmissionModule],
    [K8S_NETWORK_POLICY_SEGMENTATION_MODULE_ID, k8sNetworkPolicySegmentationModule],
    [K8S_ETCD_SECRETS_ENCRYPTION_MODULE_ID, k8sEtcdSecretsEncryptionModule],
  ]);
