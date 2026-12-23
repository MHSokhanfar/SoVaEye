<#
.SYNOPSIS
  SoVaEye Stage 8I.1 + 8I.2 Read-Only Offline Collector for Cloud & Microsoft 365 (v1.1.0)

.DESCRIPTION
  Produces a bounded, sanitized JSON evidence bundle conforming to:
    schemaId:      sovaeye.cloud_m365.offline_bundle
    schemaVersion: 1.1.0

  STRICT READ-ONLY & SECRET-HYGIENE GUARANTEES:
  - Uses ONLY approved read-only platform CLI/SDK commands (az, aws, Get-Mg*, Get-AdminAuditLogConfig, Get-SPOTenant).
  - NEVER modifies tenants, subscriptions, users, roles, applications, Conditional Access, Exchange, SharePoint, storage, audit trails, or firewall/NSG rules.
  - NEVER collects passwords, OAuth access/refresh tokens, client secrets, SAS keys, AWS secret access keys,
    private keys, recovery codes, MFA secrets, stored storage object payloads, raw audit event streams, or mailbox content.
  - Enforces strict output size cap (491,520 bytes) and object count bounds.
  - Explicitly records runtimeEnforcementVerified = $false, runtimeIngestionVerified = $false, and
    runtimeReachabilityVerified = $false so SoVaEye distinguishes configuration metadata from runtime verification.

.EXAMPLE
  ./sovaeye-cloud-m365-collector.ps1 -Provider azure_m365 -TenantDomain contoso.onmicrosoft.com -OutputPath ./sovaeye-cloud-bundle.json
#>

[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [ValidateSet('azure_m365', 'microsoft_365', 'azure', 'aws', 'gcp', 'multi_cloud')]
  [string]$Provider,

  [Parameter(Mandatory = $false)]
  [string]$TenantId = '',

  [Parameter(Mandatory = $false)]
  [string]$TenantDomain = '',

  [Parameter(Mandatory = $false)]
  [string]$SubscriptionId = '',

  [Parameter(Mandatory = $false)]
  [string]$AccountId = '',

  [Parameter(Mandatory = $false)]
  [string]$ProjectId = '',

  [Parameter(Mandatory = $false)]
  [string]$DisplayName = '',

  [Parameter(Mandatory = $false)]
  [string]$Environment = 'production',

  [Parameter(Mandatory = $false)]
  [string]$Region = '',

  [Parameter(Mandatory = $false)]
  [ValidateRange(10, 200)]
  [int]$MaxObjects = 150,

  [Parameter(Mandatory = $false)]
  [string]$OutputPath = './sovaeye-cloud-m365-bundle.json'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$CollectorVersion = '1.1.0'
$SchemaId = 'sovaeye.cloud_m365.offline_bundle'
$SchemaVersion = '1.1.0'
$MaxOutputBytes = 491520

$CollectionErrors = New-Object System.Collections.Generic.List[object]
$TruncatedSections = New-Object System.Collections.Generic.List[string]

function Add-CollectionError {
  param(
    [string]$Section,
    [string]$Item,
    [string]$Code,
    [string]$Message
  )
  $CollectionErrors.Add([ordered]@{
    section = $Section
    item    = $Item
    code    = $Code
    message = $Message
  })
}

if (-not $DisplayName) {
  $DisplayName = if ($TenantDomain) { $TenantDomain }
    elseif ($TenantId) { $TenantId }
    elseif ($SubscriptionId) { $SubscriptionId }
    elseif ($AccountId) { $AccountId }
    elseif ($ProjectId) { $ProjectId }
    else { 'unnamed-cloud-scope' }
}

# Section 1: Cloud IAM Posture (read-only metadata only; zero secret keys)
$IamSection = [ordered]@{
  status                                       = 'unavailable'
  inventoryComplete                            = $false
  rootAccountApplicable                        = ($Provider -eq 'aws')
  rootHardwareMfaEnabled                       = $null
  rootMfaEnabled                               = $null
  rootAccessKeysActiveCount                    = $null
  staticAccessKeys                             = $null
  wildcardPolicies                             = $null
  workloadIdentityFederationEnabled            = $null
  longLivedServiceAccountKeyCount              = $null
  privilegedServicePrincipalsWithoutExpiryCount = $null
  runtimeEffectiveAccessVerified               = $false
  entriesTruncated                             = $false
}

if ($Provider -in @('aws', 'multi_cloud') -and (Get-Command aws -ErrorAction SilentlyContinue)) {
  try {
    $summaryRaw = & aws iam get-account-summary --output json 2>$null
    if ($LASTEXITCODE -eq 0 -and $summaryRaw) {
      $summaryObj = $summaryRaw | ConvertFrom-Json
      $map = $summaryObj.SummaryMap
      $IamSection.status = 'ok'
      $IamSection.rootAccountApplicable = $true
      $IamSection.rootMfaEnabled = ($map.AccountMFAEnabled -eq 1)
      $IamSection.rootAccessKeysActiveCount = [int]($map.AccountAccessKeysPresent)
      $IamSection.inventoryComplete = $false
      Add-CollectionError -Section 'iamPosture' -Item 'aws_iam_details' -Code 'PARTIAL_COLLECTION' `
        -Message 'AWS get-account-summary collected; export credential report and IAM policy attachment summaries separately for full key-age and wildcard coverage.'
    } else {
      Add-CollectionError -Section 'iamPosture' -Item 'aws_iam' -Code 'AWS_CLI_READ_FAILED' `
        -Message 'Read-only aws iam get-account-summary returned non-zero exit code.'
    }
  } catch {
    Add-CollectionError -Section 'iamPosture' -Item 'aws_iam' -Code 'AWS_IAM_ERROR' `
      -Message $_.Exception.Message
  }
} elseif ($Provider -in @('azure', 'azure_m365', 'multi_cloud') -and (Get-Command az -ErrorAction SilentlyContinue)) {
  try {
    $ownersRaw = & az role assignment list --role Owner --all --query "[].{principalType:principalType,scope:scope}" --output json 2>$null
    if ($LASTEXITCODE -eq 0 -and $ownersRaw) {
      $owners = @($ownersRaw | ConvertFrom-Json)
      $bounded = @($owners | Select-Object -First $MaxObjects)
      if ($owners.Count -gt $MaxObjects) {
        $IamSection.entriesTruncated = $true
        $TruncatedSections.Add('iamPosture.wildcardPolicies')
      }
      $wildcardList = @()
      $idx = 0
      foreach ($o in $bounded) {
        $idx++
        $wildcardList += [ordered]@{
          policyName           = 'Owner'
          principalRef         = "principal-$idx"
          principalType        = ($o.principalType | ForEach-Object { $_.ToString().ToLowerInvariant() })
          directUserAssignment = ($o.principalType -eq 'User')
          hasFullWildcard      = $true
          scope                = [string]$o.scope
        }
      }
      $IamSection.status = 'ok'
      $IamSection.rootAccountApplicable = $false
      $IamSection.wildcardPolicies = $wildcardList
      $IamSection.inventoryComplete = (-not $IamSection.entriesTruncated)
    } else {
      Add-CollectionError -Section 'iamPosture' -Item 'az_role_assignment' -Code 'AZ_CLI_READ_FAILED' `
        -Message 'Read-only az role assignment list failed or lacked Reader role.'
    }
  } catch {
    Add-CollectionError -Section 'iamPosture' -Item 'az_role_assignment' -Code 'AZ_IAM_ERROR' `
      -Message $_.Exception.Message
  }
} else {
  Add-CollectionError -Section 'iamPosture' -Item 'cli_availability' -Code 'TOOL_UNAVAILABLE' `
    -Message 'No approved read-only cloud IAM CLI (aws/az) was available or applicable for this provider.'
}

# Section 2: Cloud Object Storage Metadata (never downloads object payloads or keys)
$StorageSection = [ordered]@{
  status                          = 'unavailable'
  inventoryComplete               = $false
  accountBlockPublicAccessEnabled = $null
  buckets                         = $null
  encryptionEffectivenessVerified = $false
  entriesTruncated                = $false
}

if ($Provider -in @('azure', 'azure_m365', 'multi_cloud') -and (Get-Command az -ErrorAction SilentlyContinue)) {
  try {
    $acctsRaw = & az storage account list --query "[].{name:name,location:location,allowBlobPublicAccess:allowBlobPublicAccess,httpsOnly:enableHttpsTrafficOnly,minTls:minimumTlsVersion,allowSharedKey:allowSharedKeyAccess,keySource:encryption.keySource}" --output json 2>$null
    if ($LASTEXITCODE -eq 0 -and $acctsRaw) {
      $accts = @($acctsRaw | ConvertFrom-Json)
      $bounded = @($accts | Select-Object -First $MaxObjects)
      if ($accts.Count -gt $MaxObjects) {
        $StorageSection.entriesTruncated = $true
        $TruncatedSections.Add('objectStorage.buckets')
      }
      $bucketList = @()
      foreach ($a in $bounded) {
        $encType = if ($a.keySource -eq 'Microsoft.Keyvault') { 'kms_cmek' } else { 'provider_managed' }
        $bucketList += [ordered]@{
          name                        = [string]$a.name
          provider                    = 'azure_storage'
          region                      = [string]$a.location
          publicRead                  = ($a.allowBlobPublicAccess -eq $true)
          publicWrite                 = $false
          publicList                  = ($a.allowBlobPublicAccess -eq $true)
          allowBlobPublicAccess       = ($a.allowBlobPublicAccess -eq $true)
          blockPublicAccessEnabled    = ($a.allowBlobPublicAccess -eq $false)
          httpsOnlyEnforced           = ($a.httpsOnly -eq $true)
          minTlsVersion               = [string]$a.minTls
          encryptionAtRestEnabled     = $true
          encryptionType              = $encType
          versioningEnabled           = $null
          softDeleteEnabled           = $null
          immutabilityPolicyConfigured = $null
          allowSharedKeyAccess        = if ($null -eq $a.allowSharedKey) { $true } else { [bool]$a.allowSharedKey }
        }
      }
      $StorageSection.status = 'ok'
      $StorageSection.buckets = $bucketList
      $StorageSection.inventoryComplete = (-not $StorageSection.entriesTruncated)
    } else {
      Add-CollectionError -Section 'objectStorage' -Item 'az_storage_account' -Code 'AZ_STORAGE_READ_FAILED' `
        -Message 'Read-only az storage account list failed or lacked Reader access.'
    }
  } catch {
    Add-CollectionError -Section 'objectStorage' -Item 'az_storage_account' -Code 'AZ_STORAGE_ERROR' `
      -Message $_.Exception.Message
  }
} else {
  Add-CollectionError -Section 'objectStorage' -Item 'storage_cli' -Code 'TOOL_UNAVAILABLE' `
    -Message 'No approved read-only object storage metadata CLI was executed for this provider.'
}

# Section 3: Microsoft 365 & Entra ID Tenant Policy Metadata (strictly read-only Get-Mg* / EXO / SPO)
$M365Section = [ordered]@{
  status                                  = if ($Provider -in @('aws', 'gcp')) { 'not_applicable' } else { 'unavailable' }
  inventoryComplete                       = $false
  globalAdminCount                        = $null
  globalAdminMfaEnforced                  = $null
  globalAdminPhishingResistantMfaEnforced = $null
  securityDefaultsEnabled                 = $null
  conditionalAccessPolicies               = $null
  legacyAuthBlocked                       = $null
  guestInviteSetting                      = $null
  userAppConsentRestricted                = $null
  highPrivilegeAppGrants                  = $null
  exchangeExternalForwardingBlocked       = $null
  emailAuthDomains                        = $null
  sharePointAnonymousLinksDisabled        = $null
  oneDriveAnonymousLinksDisabled          = $null
  unifiedAuditLogEnabled                  = $null
  defenderBaselineConfigured              = $null
  runtimePolicyEnforcementVerified        = $false
  entriesTruncated                        = $false
}

if ($Provider -in @('azure_m365', 'microsoft_365', 'multi_cloud')) {
  if (Get-Command Get-MgPolicyIdentitySecurityDefaultEnforcementPolicy -ErrorAction SilentlyContinue) {
    try {
      $secDef = Get-MgPolicyIdentitySecurityDefaultEnforcementPolicy -ErrorAction Stop
      $M365Section.securityDefaultsEnabled = [bool]$secDef.IsEnabled
      $M365Section.status = 'ok'
    } catch {
      Add-CollectionError -Section 'm365Tenant' -Item 'security_defaults' -Code 'GRAPH_READ_ERROR' `
        -Message $_.Exception.Message
    }
  } else {
    Add-CollectionError -Section 'm365Tenant' -Item 'microsoft_graph_sdk' -Code 'MODULE_UNAVAILABLE' `
      -Message 'Microsoft.Graph read-only PowerShell module not loaded in current session; Connect-MgGraph with read-only Policy.Read.All / Directory.Read.All scopes to populate Entra ID policy metadata.'
  }

  if (Get-Command Get-MgIdentityConditionalAccessPolicy -ErrorAction SilentlyContinue) {
    try {
      $caPolicies = @(Get-MgIdentityConditionalAccessPolicy -Top $MaxObjects -ErrorAction Stop)
      $caSummaries = @()
      foreach ($p in $caPolicies) {
        $clientTypes = @($p.Conditions.ClientAppTypes)
        $builtIn = @($p.GrantControls.BuiltInControls)
        $caSummaries += [ordered]@{
          name                         = [string]$p.DisplayName
          state                        = [string]$p.State
          targetsAllUsers              = (@($p.Conditions.Users.IncludeUsers) -contains 'All')
          targetsPrivilegedRoles       = (@($p.Conditions.Users.IncludeRoles).Count -gt 0)
          blocksLegacyAuth             = (($clientTypes -contains 'exchangeActiveSync' -or $clientTypes -contains 'other') -and ($builtIn -contains 'block'))
          requiresMfa                  = ($builtIn -contains 'mfa')
          requiresPhishingResistantMfa = ($null -ne $p.GrantControls.AuthenticationStrength)
          excludedUsersCount           = @($p.Conditions.Users.ExcludeUsers).Count
          excludedGroupsCount          = @($p.Conditions.Users.ExcludeGroups).Count
        }
      }
      $M365Section.conditionalAccessPolicies = $caSummaries
      $M365Section.status = 'ok'
    } catch {
      Add-CollectionError -Section 'm365Tenant' -Item 'conditional_access' -Code 'GRAPH_READ_ERROR' `
        -Message $_.Exception.Message
    }
  }
}

# Section 4: Cloud Control-Plane Audit Trails (read-only metadata only; never raw audit events)
$AuditTrailsSection = [ordered]@{
  status                   = 'unavailable'
  inventoryComplete        = $false
  trails                   = $null
  expectedScopes           = @($SubscriptionId, $AccountId, $ProjectId | Where-Object { $_ })
  coveredScopes            = @()
  criticalAdminAlertRules  = $null
  runtimeIngestionVerified = $false
  entriesTruncated         = $false
}

if ($Provider -in @('aws', 'multi_cloud') -and (Get-Command aws -ErrorAction SilentlyContinue)) {
  try {
    $trailsRaw = & aws cloudtrail describe-trails --include-shadow-trails --output json 2>$null
    if ($LASTEXITCODE -eq 0 -and $trailsRaw) {
      $parsedTrails = @((($trailsRaw | ConvertFrom-Json).trailList))
      $bounded = @($parsedTrails | Select-Object -First ([Math]::Min($MaxObjects, 100)))
      if ($parsedTrails.Count -gt 100) {
        $AuditTrailsSection.entriesTruncated = $true
        $TruncatedSections.Add('auditTrails.trails')
      }
      $trailOut = @()
      foreach ($t in $bounded) {
        $trailOut += [ordered]@{
          name                            = [string]$t.Name
          provider                        = 'aws_cloudtrail'
          scopeId                         = if ($AccountId) { $AccountId } else { [string]$t.HomeRegion }
          enabled                         = $true
          isMultiRegion                   = [bool]$t.IsMultiRegionTrail
          organizationWide                = [bool]$t.IsOrganizationTrail
          includesGlobalServices          = [bool]$t.IncludeGlobalServiceEvents
          capturesManagementEvents        = $true
          capturesAdminActivity           = $true
          capturesDataEvents              = $null
          destinationType                 = if ($t.S3BucketName) { 'object_storage' } else { 'none' }
          destinationRef                  = if ($t.S3BucketName) { [string]$t.S3BucketName } else { $null }
          centralizedForwardingConfigured = ([bool]$t.CloudWatchLogsLogGroupArn -or [bool]$t.IsOrganizationTrail)
          retentionDays                   = $null
          logFileValidationEnabled        = [bool]$t.LogFileValidationEnabled
          encryptionAtRestEnabled         = $true
          kmsKeyEncryptionEnabled         = (-not [string]::IsNullOrWhiteSpace([string]$t.KmsKeyId))
          retentionLockConfigured         = $null
          destinationPublicAccessBlocked  = $null
          destinationAccessRestricted     = $null
        }
      }
      $AuditTrailsSection.status = 'ok'
      $AuditTrailsSection.trails = $trailOut
      $AuditTrailsSection.inventoryComplete = (-not $AuditTrailsSection.entriesTruncated)
    } else {
      Add-CollectionError -Section 'auditTrails' -Item 'aws_cloudtrail' -Code 'AWS_CLOUDTRAIL_READ_FAILED' `
        -Message 'Read-only aws cloudtrail describe-trails returned non-zero exit code.'
    }
  } catch {
    Add-CollectionError -Section 'auditTrails' -Item 'aws_cloudtrail' -Code 'AWS_CLOUDTRAIL_ERROR' `
      -Message $_.Exception.Message
  }
} elseif ($Provider -in @('azure', 'azure_m365', 'multi_cloud') -and (Get-Command az -ErrorAction SilentlyContinue)) {
  try {
    $diagRaw = & az monitor diagnostic-settings subscription list --output json 2>$null
    if ($LASTEXITCODE -eq 0 -and $diagRaw) {
      $diagList = @((($diagRaw | ConvertFrom-Json).value))
      $bounded = @($diagList | Select-Object -First ([Math]::Min($MaxObjects, 100)))
      $trailOut = @()
      foreach ($d in $bounded) {
        $hasAdmin = @($d.logs | Where-Object { $_.category -eq 'Administrative' -and $_.enabled -eq $true }).Count -gt 0
        $destType = if ($d.workspaceId) { 'log_analytics' } elseif ($d.storageAccountId) { 'object_storage' } elseif ($d.eventHubAuthorizationRuleId) { 'event_hub' } else { 'none' }
        $trailOut += [ordered]@{
          name                            = [string]$d.name
          provider                        = 'azure_activity_log'
          scopeId                         = if ($SubscriptionId) { $SubscriptionId } else { $DisplayName }
          enabled                         = $hasAdmin
          isMultiRegion                   = $true
          organizationWide                = $false
          includesGlobalServices          = $true
          capturesManagementEvents        = $hasAdmin
          capturesAdminActivity           = $hasAdmin
          capturesDataEvents              = $false
          destinationType                 = $destType
          destinationRef                  = if ($d.workspaceId) { [string]$d.workspaceId } elseif ($d.storageAccountId) { [string]$d.storageAccountId } else { $null }
          centralizedForwardingConfigured = ($destType -ne 'none')
          retentionDays                   = $null
          logFileValidationEnabled        = $null
          encryptionAtRestEnabled         = $true
          kmsKeyEncryptionEnabled         = $null
          retentionLockConfigured         = $null
          destinationPublicAccessBlocked  = $null
          destinationAccessRestricted     = $null
        }
      }
      $AuditTrailsSection.status = 'ok'
      $AuditTrailsSection.trails = $trailOut
      $AuditTrailsSection.inventoryComplete = $true
    } else {
      Add-CollectionError -Section 'auditTrails' -Item 'az_monitor_diag' -Code 'AZ_AUDIT_READ_FAILED' `
        -Message 'Read-only az monitor diagnostic-settings subscription list failed or lacked Monitoring Reader role.'
    }
  } catch {
    Add-CollectionError -Section 'auditTrails' -Item 'az_monitor_diag' -Code 'AZ_AUDIT_ERROR' `
      -Message $_.Exception.Message
  }
} else {
  Add-CollectionError -Section 'auditTrails' -Item 'audit_cli' -Code 'TOOL_UNAVAILABLE' `
    -Message 'No approved read-only audit trail CLI (aws/az) was executed for this provider.'
}

# Section 5: Cloud Network Perimeter Security Groups / NSGs & Flow Logs (read-only metadata only)
$NetworkPerimeterSection = [ordered]@{
  status                      = if ($Provider -eq 'microsoft_365') { 'not_applicable' } else { 'unavailable' }
  inventoryComplete           = $false
  securityGroups              = $null
  publicManagementInterfaces  = $null
  flowLogCoverage             = $null
  expectedNetworkScopes       = @($SubscriptionId, $AccountId, $ProjectId | Where-Object { $_ })
  runtimeReachabilityVerified = $false
  entriesTruncated            = $false
}

if ($Provider -in @('azure', 'azure_m365', 'multi_cloud') -and (Get-Command az -ErrorAction SilentlyContinue)) {
  try {
    $nsgsRaw = & az network nsg list --output json 2>$null
    if ($LASTEXITCODE -eq 0 -and $nsgsRaw) {
      $nsgs = @($nsgsRaw | ConvertFrom-Json)
      $bounded = @($nsgs | Select-Object -First ([Math]::Min($MaxObjects, 150)))
      if ($nsgs.Count -gt 150) {
        $NetworkPerimeterSection.entriesTruncated = $true
        $TruncatedSections.Add('networkPerimeter.securityGroups')
      }
      $sgOut = @()
      foreach ($nsg in $bounded) {
        $ruleOut = @()
        foreach ($r in @($nsg.securityRules | Select-Object -First 100)) {
          $cidrs = @()
          if ($r.sourceAddressPrefix) { $cidrs += [string]$r.sourceAddressPrefix }
          if ($r.sourceAddressPrefixes) { $cidrs += @($r.sourceAddressPrefixes | ForEach-Object { [string]$_ }) }
          $portRange = [string]$r.destinationPortRange
          $fromP = $null; $toP = $null
          if ($portRange -match '^\d+$') { $fromP = [int]$portRange; $toP = [int]$portRange }
          elseif ($portRange -match '^(\d+)-(\d+)$') { $fromP = [int]$Matches[1]; $toP = [int]$Matches[2] }
          $ruleOut += [ordered]@{
            ruleId             = [string]$r.name
            direction          = if ($r.direction -eq 'Outbound') { 'egress' } else { 'ingress' }
            action             = if ($r.access -eq 'Deny') { 'deny' } else { 'allow' }
            protocol           = if ($r.protocol -eq '*') { 'all' } else { ([string]$r.protocol).ToLowerInvariant() }
            fromPort           = $fromP
            toPort             = $toP
            cidrBlocks         = $cidrs
            referencedGroupIds = @()
            priority           = [int]$r.priority
            description        = if ($r.description) { [string]$r.description } else { $null }
          }
        }
        $sgOut += [ordered]@{
          id                    = [string]$nsg.id
          name                  = [string]$nsg.name
          provider              = 'azure_nsg'
          scopeId               = if ($SubscriptionId) { $SubscriptionId } else { $DisplayName }
          vpcOrVnetId           = $null
          isDefaultGroup        = $false
          attachedResourceCount = @($nsg.subnets).Count + @($nsg.networkInterfaces).Count
          defaultDenyIngress    = $true
          defaultDenyEgress     = $false
          rules                 = $ruleOut
        }
      }
      $NetworkPerimeterSection.status = 'ok'
      $NetworkPerimeterSection.securityGroups = $sgOut
      $NetworkPerimeterSection.inventoryComplete = (-not $NetworkPerimeterSection.entriesTruncated)
    } else {
      Add-CollectionError -Section 'networkPerimeter' -Item 'az_network_nsg' -Code 'AZ_NSG_READ_FAILED' `
        -Message 'Read-only az network nsg list failed or lacked Network Reader role.'
    }
  } catch {
    Add-CollectionError -Section 'networkPerimeter' -Item 'az_network_nsg' -Code 'AZ_NSG_ERROR' `
      -Message $_.Exception.Message
  }
} elseif ($Provider -ne 'microsoft_365') {
  Add-CollectionError -Section 'networkPerimeter' -Item 'network_cli' -Code 'TOOL_UNAVAILABLE' `
    -Message 'No approved read-only network perimeter CLI was executed for this provider.'
}

$Bundle = [ordered]@{
  schemaId         = $SchemaId
  schemaVersion    = $SchemaVersion
  collector        = [ordered]@{
    name     = 'sovaeye-cloud-m365-collector.ps1'
    version  = $CollectorVersion
    readOnly = $true
  }
  collectedAt      = (Get-Date).ToUniversalTime().ToString('o')
  scope            = [ordered]@{
    coverageLevel              = if ($Provider -eq 'microsoft_365') { 'tenant_metadata_only' } elseif ($Provider -in @('aws', 'gcp', 'azure')) { 'cloud_account_metadata_only' } else { 'tenant_and_subscription_metadata' }
    collectionMethod           = 'offline_readonly_cloud_cli_export'
    collectionSource           = $DisplayName
    includedScopes             = @($TenantDomain, $TenantId, $SubscriptionId, $AccountId, $ProjectId | Where-Object { $_ })
    excludedScopes             = @()
    inventoryComplete          = ($CollectionErrors.Count -eq 0)
    runtimeEnforcementVerified = $false
    unsupportedAreas           = @(
      'live_cloud_api_probing',
      'stored_object_payload_inspection',
      'mailbox_content_inspection',
      'raw_audit_event_stream_ingestion',
      'live_external_port_scanning',
      'oauth_token_or_secret_export'
    )
    limitsApplied              = [ordered]@{
      maxPrincipals     = $MaxObjects
      maxStorageBuckets = $MaxObjects
      maxPolicies       = $MaxObjects
      maxOutputBytes    = $MaxOutputBytes
      maxRuntimeSeconds = 90
    }
    truncatedSections          = @($TruncatedSections)
  }
  tenant           = [ordered]@{
    provider       = $Provider
    tenantId       = if ($TenantId) { $TenantId } else { $null }
    tenantDomain   = if ($TenantDomain) { $TenantDomain } else { $null }
    subscriptionId = if ($SubscriptionId) { $SubscriptionId } else { $null }
    accountId      = if ($AccountId) { $AccountId } else { $null }
    projectId      = if ($ProjectId) { $ProjectId } else { $null }
    displayName    = $DisplayName
    environment    = $Environment
    region         = if ($Region) { $Region } else { $null }
  }
  collectionErrors = @($CollectionErrors)
  modules          = [ordered]@{
    iamPosture       = $IamSection
    objectStorage    = $StorageSection
    m365Tenant       = $M365Section
    auditTrails      = $AuditTrailsSection
    networkPerimeter = $NetworkPerimeterSection
  }
}

$Json = $Bundle | ConvertTo-Json -Depth 10
$ByteLen = [System.Text.Encoding]::UTF8.GetByteCount($Json)
if ($ByteLen -gt $MaxOutputBytes) {
  throw "Exported Cloud & Microsoft 365 bundle ($ByteLen bytes) exceeds SoVaEye maximum offline payload limit ($MaxOutputBytes bytes). Lower -MaxObjects and re-run."
}

[System.IO.File]::WriteAllText($OutputPath, $Json, [System.Text.UTF8Encoding]::new($false))
Write-Output "SoVaEye read-only Cloud & Microsoft 365 bundle written to $OutputPath ($ByteLen bytes)."
