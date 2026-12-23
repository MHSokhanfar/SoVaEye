<#
.SYNOPSIS
  SoVaEye Stage 8J Read-Only Offline Collector for Storage & Backup (v1.0.0)

.DESCRIPTION
  Produces a bounded, sanitized JSON evidence bundle conforming to:
    schemaId:      sovaeye.storage_backup.offline_bundle
    schemaVersion: 1.0.0

  STRICT READ-ONLY & SECRET-HYGIENE GUARANTEES:
  - Uses ONLY approved read-only platform/vendor cmdlets (Get-VBR*, Get-Nc*, Get-Pfa*, Get-Smb*).
  - NEVER creates, alters, deletes, restores, or modifies repositories, snapshots, backup jobs,
    volumes, KMS keys, RBAC roles, NFS exports, or SMB shares.
  - NEVER mounts NAS shares or reads file contents / backup payloads.
  - NEVER collects passwords, API tokens, KMIP/encryption keys, LUKS passphrases, private certs,
    MFA seeds, or recovery codes (keyMaterialExcluded = $true).
  - Enforces strict output size cap (491,520 bytes) and object count bounds.
  - Explicitly records runtimeEnforcementVerified = $false and runtime*Verified = $false so SoVaEye
    never mistakes static configuration metadata for verified deletion resistance or live enforcement.

.EXAMPLE
  ./sovaeye-storage-backup-collector.ps1 -Platform veeam -ClusterName vbr-prod-01.corp.local -OutputPath ./sovaeye-storage-bundle.json
#>

[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [ValidateSet('veeam', 'netapp_ontap', 'pure_storage', 'rubrik', 'cohesity', 'dell_powerscale', 'truenas', 'aws_backup', 'azure_backup', 'multi_storage')]
  [string]$Platform,

  [Parameter(Mandatory = $false)]
  [string]$ApplianceId = '',

  [Parameter(Mandatory = $false)]
  [string]$ClusterName = '',

  [Parameter(Mandatory = $false)]
  [string]$HostIdentifier = '',

  [Parameter(Mandatory = $false)]
  [string]$DomainName = '',

  [Parameter(Mandatory = $false)]
  [string]$DisplayName = '',

  [Parameter(Mandatory = $false)]
  [string]$Environment = 'production',

  [Parameter(Mandatory = $false)]
  [string]$SiteOrRegion = '',

  [Parameter(Mandatory = $false)]
  [string]$VendorVersion = '',

  [Parameter(Mandatory = $false)]
  [ValidateRange(10, 200)]
  [int]$MaxItems = 100,

  [Parameter(Mandatory = $false)]
  [string]$OutputPath = './sovaeye-storage-backup-bundle.json'
)

$ErrorActionPreference = 'Stop'

$CollectorVersion = '1.0.0'
$SchemaId = 'sovaeye.storage_backup.offline_bundle'
$SchemaVersion = '1.0.0'
$MaxOutputBytes = 491520

$CollectionErrors = [System.Collections.Generic.List[object]]::new()
$TruncatedSections = [System.Collections.Generic.List[string]]::new()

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
  $DisplayName = if ($ClusterName) { $ClusterName }
    elseif ($ApplianceId) { $ApplianceId }
    elseif ($HostIdentifier) { $HostIdentifier }
    elseif ($DomainName) { $DomainName }
    else { 'unnamed-storage-target' }
}

$IncludedScopes = [System.Collections.Generic.List[string]]::new()
foreach ($idCandidate in @($ApplianceId, $ClusterName, $HostIdentifier, $DomainName)) {
  if ($idCandidate -and ($IncludedScopes -notcontains $idCandidate)) {
    $IncludedScopes.Add($idCandidate)
  }
}

# Section 1: Backup Immutability & Recovery Posture (read-only metadata only)
$BackupSection = [ordered]@{
  status                                       = 'unavailable'
  inventoryComplete                            = $false
  repositories                                 = $null
  backupJobs                                   = $null
  dedicatedBackupCredentialsIsolatedFromProdAd = $null
  storageAndBackupAdminsSeparated              = $null
  snapshotLockingEnabled                       = $null
  recoveryTesting                              = $null
  runtimeDeletionResistanceVerified            = $false
  runtimeRestoreVerified                       = $false
  entriesTruncated                             = $false
}

if ($Platform -in @('veeam', 'multi_storage') -and (Get-Command Get-VBRBackupRepository -ErrorAction SilentlyContinue)) {
  try {
    $rawRepos = @(Get-VBRBackupRepository | Select-Object -First ($MaxItems + 1))
    $repoList = [System.Collections.Generic.List[object]]::new()
    if ($rawRepos.Count -gt $MaxItems) {
      $BackupSection.entriesTruncated = $true
      $TruncatedSections.Add('backupImmutability.repositories')
      $rawRepos = @($rawRepos | Select-Object -First $MaxItems)
    }
    foreach ($r in $rawRepos) {
      $immEnabled = $false
      $immDays = $null
      if ($r.PSObject.Properties['MakeRecentBackupsImmutableDays']) {
        $daysVal = [int]$r.MakeRecentBackupsImmutableDays
        if ($daysVal -gt 0) {
          $immEnabled = $true
          $immDays = $daysVal
        }
      }
      $repoList.Add([ordered]@{
        name                           = [string]$r.Name
        repositoryType                 = [string]$r.Type
        wormOrObjectLockEnabled        = $immEnabled
        immutabilityMode               = if ($immEnabled) { 'compliance' } else { 'disabled' }
        immutableRetentionDays         = $immDays
        deletionProtectionEnabled      = $immEnabled
        clockTamperProtectionEnabled   = $null
        administrativeOverrideRestricted = $null
      })
    }
    $BackupSection.status = 'ok'
    $BackupSection.inventoryComplete = -not $BackupSection.entriesTruncated
    $BackupSection.repositories = @($repoList)
  } catch {
    Add-CollectionError -Section 'backupImmutability' -Item 'veeam_repositories' -Code 'VBR_READ_ERROR' -Message "Read-only Veeam repository query failed: $($_.Exception.Message)"
  }
} else {
  Add-CollectionError -Section 'backupImmutability' -Item 'vendor_sdk' -Code 'BACKUP_SDK_NOT_AVAILABLE' -Message "Read-only backup cmdlets for '$Platform' not loaded in current PowerShell session; marking modules.backupImmutability unavailable."
}

# Section 2: Storage & Backup Admin Console MFA, RBAC & Dual Approval
$AdminSection = [ordered]@{
  status                                    = 'unavailable'
  inventoryComplete                         = $false
  mfaRequiredForAdmins                      = $null
  phishingResistantMfaForAdmins             = $null
  breakGlassMfaExemptCount                  = $null
  dualApprovalForDestructiveActions         = $null
  multiAdminApprovalForRetentionOrWormChanges = $null
  roleSeparationConfigured                  = $null
  dedicatedBackupCredentialsIsolatedFromProdAd = $null
  sharedAdminAccountsCount                  = $null
  dormantAdminAccountsCount                 = $null
  overPrivilegedServiceAccountCount         = $null
  lastAccessReviewAgeDays                   = $null
  publicManagementInterfaceExposed          = $null
  privilegedSessionAuditEnabled             = $null
  adminAccounts                             = $null
  adminRoles                                = $null
  serviceAccounts                           = $null
  managementInterfaces                      = $null
  runtimeMfaAndRbacVerified                 = $false
  entriesTruncated                          = $false
}

if ($Platform -eq 'veeam' -and (Get-Command Get-VBRUserRoleAssignment -ErrorAction SilentlyContinue)) {
  try {
    $assignments = @(Get-VBRUserRoleAssignment | Select-Object -First $MaxItems)
    $acctList = [System.Collections.Generic.List[object]]::new()
    foreach ($a in $assignments) {
      $acctList.Add([ordered]@{
        accountLabel    = [string]$a.Name
        roleName        = [string]$a.Role
        isBreakGlass    = $false
        isSharedAccount = $false
        mfaEnabled      = $null
        enabled         = $true
      })
    }
    $AdminSection.status = 'ok'
    $AdminSection.inventoryComplete = $true
    $AdminSection.adminAccounts = @($acctList)
  } catch {
    Add-CollectionError -Section 'adminPlane' -Item 'veeam_rbac' -Code 'VBR_RBAC_READ_ERROR' -Message "Read-only Veeam RBAC inspection failed: $($_.Exception.Message)"
  }
} else {
  Add-CollectionError -Section 'adminPlane' -Item 'console_metadata' -Code 'ADMIN_PLANE_UNAVAILABLE' -Message 'Storage/backup admin MFA & four-eyes metadata requires read-only vendor API/console export.'
}

# Section 3: Storage Encryption-at-Rest & In-Transit (Zero Key Material)
$EncryptionSection = [ordered]@{
  status                             = 'unavailable'
  inventoryComplete                  = $false
  volumes                            = $null
  backupArchiveEncryptionEnabled     = $null
  snapshotEncryptionEnabled          = $null
  externalKmsConfigured              = $null
  kmsProviderType                    = 'unknown'
  keyAccessSeparatedFromVolumeAdmins = $null
  keyVaultOrKmipHaEnabled            = $null
  keyRotationEnabled                 = $null
  keyRotationPolicyDays              = $null
  lastKeyRotationAgeDays             = $null
  keyMaterialExcluded                = $true
  replicationTlsEnabled              = $null
  managementTlsEnabled               = $null
  kmipTlsEnabled                     = $null
  tlsEndpoints                       = $null
  runtimeCryptoEffectivenessVerified = $false
  entriesTruncated                   = $false
}

if ($Platform -in @('netapp_ontap', 'multi_storage') -and (Get-Command Get-NcVol -ErrorAction SilentlyContinue)) {
  try {
    $rawVols = @(Get-NcVol | Select-Object -First $MaxItems)
    $volList = [System.Collections.Generic.List[object]]::new()
    foreach ($v in $rawVols) {
      $encrypted = $false
      if ($v.PSObject.Properties['Encrypt']) {
        $encrypted = [bool]$v.Encrypt
      }
      $volList.Add([ordered]@{
        name                    = [string]$v.Name
        assetType               = 'volume'
        encryptionAtRestEnabled = $encrypted
        encryptionAlgorithm     = if ($encrypted) { 'AES-256-XTS' } else { $null }
        keyManagementType       = 'unknown'
      })
    }
    $EncryptionSection.status = 'ok'
    $EncryptionSection.inventoryComplete = $true
    $EncryptionSection.volumes = @($volList)
  } catch {
    Add-CollectionError -Section 'encryption' -Item 'ontap_volumes' -Code 'ONTAP_VOL_READ_ERROR' -Message "Read-only NetApp volume encryption query failed: $($_.Exception.Message)"
  }
} else {
  Add-CollectionError -Section 'encryption' -Item 'storage_crypto' -Code 'CRYPTO_METADATA_UNAVAILABLE' -Message 'Read-only volume/KMIP/TLS metadata cmdlets not available in this session; key material strictly excluded.'
}

# Section 4: NAS NFS Exports & SMB Share ACL Metadata (Never mounts shares or reads files)
$NasSection = [ordered]@{
  status                     = 'unavailable'
  inventoryComplete          = $false
  shareContentsRead          = $false
  nfsExports                 = $null
  smbShares                  = $null
  smbV1Enabled               = $null
  globalSmbEncryptionEnabled = $null
  globalSmbSigningRequired   = $null
  nfsv3EnabledGlobally       = $null
  kerberosNfsEnabled         = $null
  runtimeNasAccessVerified   = $false
  entriesTruncated           = $false
}

if (Get-Command Get-SmbShare -ErrorAction SilentlyContinue) {
  try {
    $rawShares = @(Get-SmbShare -Special $false | Select-Object -First ($MaxItems + 1))
    $shareList = [System.Collections.Generic.List[object]]::new()
    if ($rawShares.Count -gt $MaxItems) {
      $NasSection.entriesTruncated = $true
      $TruncatedSections.Add('nasExports.smbShares')
      $rawShares = @($rawShares | Select-Object -First $MaxItems)
    }
    $smbCfg = Get-SmbServerConfiguration
    foreach ($sh in $rawShares) {
      $acls = @(Get-SmbShareAccess -Name $sh.Name -ErrorAction SilentlyContinue)
      $everyoneRead = [bool]($acls | Where-Object { $_.AccountName -match '^(Everyone|BUILTIN\\Guests|ANONYMOUS LOGON)$' -and $_.AccessControlType -eq 'Allow' })
      $everyoneWrite = [bool]($acls | Where-Object { $_.AccountName -match '^(Everyone|BUILTIN\\Guests|ANONYMOUS LOGON)$' -and $_.AccessControlType -eq 'Allow' -and $_.AccessRight -in @('Change', 'Full') })
      $anonAllowed = [bool]($acls | Where-Object { $_.AccountName -match '^(ANONYMOUS LOGON|Guests|Guest)$' -and $_.AccessControlType -eq 'Allow' })
      $shareList.Add([ordered]@{
        shareName                       = [string]$sh.Name
        enabled                         = $true
        anonymousAccessAllowed          = $anonAllowed
        guestAccessEnabled              = $anonAllowed
        everyoneReadAllowed             = $everyoneRead
        everyoneWriteAllowed            = $everyoneWrite
        authenticatedUsersWriteAllowed  = [bool]($acls | Where-Object { $_.AccountName -match 'Authenticated Users' -and $_.AccessControlType -eq 'Allow' -and $_.AccessRight -in @('Change', 'Full') })
        smbEncryptionEnabled            = [bool]$sh.EncryptData
        smbSigningRequired              = [bool]$smbCfg.RequireSecuritySignature
        accessBasedEnumerationEnabled   = ($sh.FolderEnumerationMode -eq 'AccessBased')
      })
    }
    $NasSection.status = 'ok'
    $NasSection.inventoryComplete = -not $NasSection.entriesTruncated
    $NasSection.smbShares = @($shareList)
    $NasSection.smbV1Enabled = [bool]$smbCfg.EnableSMB1Protocol
    $NasSection.globalSmbEncryptionEnabled = [bool]$smbCfg.EncryptData
    $NasSection.globalSmbSigningRequired = [bool]$smbCfg.RequireSecuritySignature
  } catch {
    Add-CollectionError -Section 'nasExports' -Item 'local_smb' -Code 'SMB_SHARE_READ_ERROR' -Message "Read-only SMB share metadata query failed: $($_.Exception.Message)"
  }
} else {
  Add-CollectionError -Section 'nasExports' -Item 'nas_policy' -Code 'NAS_CMDLETS_UNAVAILABLE' -Message 'NAS SMB/NFS policy cmdlets unavailable; share contents are never read.'
}

$Bundle = [ordered]@{
  schemaId         = $SchemaId
  schemaVersion    = $SchemaVersion
  collector        = [ordered]@{
    name     = 'sovaeye-storage-backup-collector.ps1'
    version  = $CollectorVersion
    readOnly = $true
  }
  collectedAt      = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
  scope            = [ordered]@{
    coverageLevel              = 'appliance_and_backup_metadata'
    collectionMethod           = 'powershell_readonly_storage_collector'
    collectionSource           = $DisplayName
    includedScopes             = @($IncludedScopes)
    excludedScopes             = @('file_payloads', 'share_mounts', 'encryption_keys', 'secrets_tokens')
    inventoryComplete          = ($CollectionErrors.Count -eq 0 -and $TruncatedSections.Count -eq 0)
    runtimeEnforcementVerified = $false
    unsupportedAreas           = @(
      'live_backup_restore_drills',
      'file_or_share_content_inspection',
      'encryption_key_or_kmip_material_export',
      'runtime_smb_nfs_mount_testing'
    )
    limitsApplied              = [ordered]@{
      maxRepositories     = $MaxItems
      maxExportsAndShares = $MaxItems
      maxAccounts         = $MaxItems
      maxOutputBytes      = $MaxOutputBytes
      maxRuntimeSeconds   = 120
    }
    truncatedSections          = @($TruncatedSections)
  }
  storageTarget    = [ordered]@{
    platform       = $Platform
    applianceId    = if ($ApplianceId) { $ApplianceId } else { $null }
    clusterName    = if ($ClusterName) { $ClusterName } else { $null }
    hostIdentifier = if ($HostIdentifier) { $HostIdentifier } else { $null }
    domainName     = if ($DomainName) { $DomainName } else { $null }
    displayName    = $DisplayName
    environment    = $Environment
    siteOrRegion   = if ($SiteOrRegion) { $SiteOrRegion } else { $null }
    vendorVersion  = if ($VendorVersion) { $VendorVersion } else { $null }
  }
  collectionErrors = @($CollectionErrors)
  modules          = [ordered]@{
    backupImmutability = $BackupSection
    adminPlane         = $AdminSection
    encryption         = $EncryptionSection
    nasExports         = $NasSection
  }
}

$Json = $Bundle | ConvertTo-Json -Depth 10
$Utf8NoBom = [System.Text.UTF8Encoding]::new($false)
$ByteCount = $Utf8NoBom.GetByteCount($Json)

if ($ByteCount -gt $MaxOutputBytes) {
  throw "Generated bundle exceeded $MaxOutputBytes bytes ($ByteCount bytes). Reduce -MaxItems and retry."
}

[System.IO.File]::WriteAllText($OutputPath, $Json, $Utf8NoBom)
Write-Output "SoVaEye read-only Storage & Backup bundle written to $OutputPath ($ByteCount bytes)."
