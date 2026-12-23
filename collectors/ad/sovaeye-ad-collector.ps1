<#
.SYNOPSIS
    SoVaEye Read-Only Active Directory & Identity Offline Evidence Collector (v1.1.0)
.DESCRIPTION
    Collects bounded, read-only Active Directory domain, Domain Controller, Kerberos,
    privileged group, LDAP hardening, ADCS template/CA, GPO/SYSVOL delegation,
    AD trust SID filtering, and KRBTGT/account lifecycle metadata into a JSON offline
    evidence bundle matching schema `sovaeye.ad_identity.offline_bundle` (v1.1.0) for
    SoVaEye's Active Directory assessment modules:
      1. ad_domain_password_fgpp
      2. ad_privileged_group_hygiene
      3. ad_kerberos_delegation_posture
      4. ad_kerberoasting_asrep_exposure
      5. ad_ldap_signing_channel_binding
      6. ad_adcs_certificate_templates
      7. ad_gpo_permissions_sysvol
      8. ad_trust_sid_filtering
      9. ad_stale_accounts_krbtgt
    Note: idp_sso_mfa_conditional_access evaluates explicit cloud/SSO IdP exports
    (`sovaeye.idp.sso_mfa` v1.0.0) and is intentionally excluded from on-prem AD DS dumps.

    STRICT READ-ONLY & PRIVACY GUARANTEES:
    - Never modifies directory objects, GPOs, trusts, templates, accounts, groups, or registry keys.
    - Never requests or enrolls ADCS certificates, never rotates KRBTGT, never disables accounts.
    - Never collects passwords, NTLM/LM hashes, Kerberos tickets (TGT/TGS), krbtgt key
      material, LSA secrets, DPAPI blobs, certificate private keys, auth tokens, OAuth
      secrets, full SYSVOL file dumps, or GPP cpassword secret strings (boolean/GPO name only).
    - Bounded by record limits, runtime limits, reparse-point safety, and <= 512 KB output budget.
    - Explicitly marks single-DC / single-domain coverage; never claims forest-wide coverage.

.PARAMETER OutputPath
    Destination path for the generated JSON bundle (default: .\sovaeye-ad-evidence.json).
.PARAMETER StaleAccountDays
    Inactivity threshold in days for summary account hygiene counters (default: 90, range: 14-365).
.PARAMETER MaxRecordsPerCategory
    Maximum number of objects collected per bounded category (default: 250, max: 500).
.PARAMETER MaxRuntimeSeconds
    Maximum collector execution budget in seconds (default: 120, max: 300).
.PARAMETER MaxOutputBytes
    Target maximum JSON byte size (default: 491520 / 480 KB, strictly <= 524288 / 512 KB).
#>
[CmdletBinding()]
param(
    [string]$OutputPath = ".\sovaeye-ad-evidence.json",
    [ValidateRange(14, 365)]
    [int]$StaleAccountDays = 90,
    [ValidateRange(10, 500)]
    [int]$MaxRecordsPerCategory = 250,
    [ValidateRange(15, 300)]
    [int]$MaxRuntimeSeconds = 120,
    [ValidateRange(32768, 524288)]
    [int]$MaxOutputBytes = 491520
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$COLLECTOR_NAME = 'sovaeye-ad-collector.ps1'
$COLLECTOR_VERSION = '1.1.0'
$SCHEMA_ID = 'sovaeye.ad_identity.offline_bundle'
$SCHEMA_VERSION = '1.1.0'

$stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
$collectionErrors = New-Object System.Collections.ArrayList
$truncatedSections = New-Object System.Collections.ArrayList
$unavailableDeps = New-Object System.Collections.ArrayList
$unsupportedAreas = New-Object System.Collections.ArrayList

function Add-CollectionError {
    param(
        [string]$Section,
        [string]$Item,
        [string]$Code,
        [string]$Message
    )
    $null = $collectionErrors.Add([ordered]@{
        section = $Section
        item    = $Item
        code    = $Code
        message = ($Message -replace "`r|`n", ' ').Substring(0, [Math]::Min(280, ($Message -replace "`r|`n", ' ').Length))
    })
}

function Test-RuntimeExceeded {
    return ($stopwatch.Elapsed.TotalSeconds -ge $MaxRuntimeSeconds)
}

function Get-RegistryValueSafe {
    param(
        [string]$Path,
        [string]$Name
    )
    try {
        if (-not (Test-Path -LiteralPath $Path)) { return $null }
        $props = Get-ItemProperty -LiteralPath $Path -ErrorAction Stop
        if ($null -ne $props.PSObject.Properties[$Name]) {
            return $props.$Name
        }
        return $null
    } catch {
        return $null
    }
}

# 1. Execution Context & Dependency Detection (never assume AD module or DC role)
$isElevated = $false
try {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    $isElevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch {
    $isElevated = $false
}

$adModuleAvailable = $false
try {
    if ($null -ne (Get-Module -ListAvailable -Name ActiveDirectory -ErrorAction SilentlyContinue)) {
        Import-Module ActiveDirectory -ErrorAction Stop
        $adModuleAvailable = $true
    } else {
        $null = $unavailableDeps.Add('ActiveDirectory PowerShell Module (RSAT-AD-PowerShell)')
        Add-CollectionError -Section 'general' -Item 'ActiveDirectoryModule' -Code 'MISSING_DEPENDENCY' -Message 'ActiveDirectory PowerShell module is not installed on this host; directory queries will be incomplete.'
    }
} catch {
    $null = $unavailableDeps.Add('ActiveDirectory PowerShell Module (Import failed)')
    Add-CollectionError -Section 'general' -Item 'ActiveDirectoryModule' -Code 'MODULE_IMPORT_FAILED' -Message $_.Exception.Message
}

$gpModuleAvailable = $false
try {
    if ($null -ne (Get-Module -ListAvailable -Name GroupPolicy -ErrorAction SilentlyContinue)) {
        $gpModuleAvailable = $true
    } else {
        $null = $unavailableDeps.Add('GroupPolicy PowerShell Module (Optional GPO cross-check)')
    }
} catch {
    $gpModuleAvailable = $false
}

# 2. Local Host & Domain Controller Detection (Read-Only CIM/WMI)
$cs = $null
$os = $null
try {
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
} catch {
    Add-CollectionError -Section 'domainController' -Item 'Win32_ComputerSystem' -Code 'WMI_READ_ERROR' -Message $_.Exception.Message
}

$domainRoleNum = if ($null -ne $cs) { [int]$cs.DomainRole } else { -1 }
$isDomainController = ($domainRoleNum -eq 4 -or $domainRoleNum -eq 5)
$partOfDomain = if ($null -ne $cs) { [bool]$cs.PartOfDomain } else { $false }
$hostName = $env:COMPUTERNAME
try {
    if ($partOfDomain -and $null -ne $cs -and $cs.Domain) {
        $hostName = "$($env:COMPUTERNAME).$($cs.Domain)"
    }
} catch {}

$buildNum = 0
$ubrVal = $null
try {
    if ($null -ne $os -and $os.BuildNumber) { $buildNum = [int]$os.BuildNumber }
    $ubrRaw = Get-RegistryValueSafe -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name 'UBR'
    if ($null -ne $ubrRaw) { $ubrVal = [int]$ubrRaw }
} catch {}

$ntdsStatus = $null
$sysvolReady = $null
$netlogonReady = $null
if ($isDomainController) {
    try {
        $ntdsSvc = Get-Service -Name 'NTDS' -ErrorAction SilentlyContinue
        if ($null -ne $ntdsSvc) { $ntdsStatus = [string]$ntdsSvc.Status }
    } catch {}
    $sysvolReady = ((Get-RegistryValueSafe -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -Name 'SysvolReady') -eq 1)
    try {
        $nlSvc = Get-Service -Name 'Netlogon' -ErrorAction SilentlyContinue
        $netlogonReady = ($null -ne $nlSvc -and [string]$nlSvc.Status -eq 'Running')
    } catch {}
}

# 3. Domain & Forest Metadata (Read-Only)
$domainMeta = [ordered]@{
    dnsRoot                     = if ($partOfDomain -and $null -ne $cs) { [string]$cs.Domain } else { 'unknown.local' }
    netBiosName                 = ''
    domainMode                  = ''
    forestMode                  = ''
    domainFunctionalLevelNumber = $null
    forestFunctionalLevelNumber = $null
    pdcEmulator                 = ''
    totalDomainControllers      = $null
    readOnlyDomainControllers   = $null
}

$dcMeta = [ordered]@{
    hostnameIdentifier = $hostName
    isDomainController = $isDomainController
    osCaption          = if ($null -ne $os) { [string]$os.Caption } else { 'Unknown' }
    osVersion          = if ($null -ne $os) { [string]$os.Version } else { '' }
    buildNumber        = $buildNum
    ubr                = $ubrVal
    architecture       = if ($null -ne $os) { [string]$os.OSArchitecture } else { '64-bit' }
    siteName           = ''
    isGlobalCatalog    = $null
    isReadOnlyDc       = $null
    roles              = @()
    ntdsServiceStatus  = $ntdsStatus
    sysvolReady        = $sysvolReady
    netlogonReady      = $netlogonReady
    replicationSummary = $null
}

$forestRootDns = $domainMeta.dnsRoot
$queriedDc = $hostName

if ($adModuleAvailable) {
    try {
        $adDomain = Get-ADDomain -ErrorAction Stop
        $adForest = Get-ADForest -ErrorAction Stop
        $domainMeta.dnsRoot = [string]$adDomain.DNSRoot
        $domainMeta.netBiosName = [string]$adDomain.NetBIOSName
        $domainMeta.domainMode = [string]$adDomain.DomainMode
        $domainMeta.forestMode = [string]$adForest.ForestMode
        $domainMeta.pdcEmulator = [string]$adDomain.PDCEmulator
        $domainMeta.totalDomainControllers = @($adDomain.ReplicaDirectoryServers).Count + @($adDomain.ReadOnlyReplicaDirectoryServers).Count
        $domainMeta.readOnlyDomainControllers = @($adDomain.ReadOnlyReplicaDirectoryServers).Count
        $forestRootDns = [string]$adForest.RootDomain

        $dcObj = Get-ADDomainController -Discover -ErrorAction SilentlyContinue
        if ($isDomainController) {
            try { $dcObj = Get-ADDomainController -Identity $env:COMPUTERNAME -ErrorAction Stop } catch {}
        }
        if ($null -ne $dcObj) {
            $queriedDc = [string]$dcObj.HostName
            $dcMeta.siteName = [string]$dcObj.Site
            $dcMeta.isGlobalCatalog = [bool]$dcObj.IsGlobalCatalog
            $dcMeta.isReadOnlyDc = [bool]$dcObj.IsReadOnly
            $dcMeta.roles = @($dcObj.OperationMasterRoles | ForEach-Object { [string]$_ })
        }

        if ($isDomainController -and (Get-Command -Name Get-ADReplicationPartnerMetadata -ErrorAction SilentlyContinue)) {
            try {
                $partners = @(Get-ADReplicationPartnerMetadata -Target $env:COMPUTERNAME -ErrorAction Stop | Select-Object -First 25)
                $failing = @($partners | Where-Object { $_.LastReplicationResult -ne 0 }).Count
                $dcMeta.replicationSummary = [ordered]@{
                    collected            = $true
                    partnerCount         = $partners.Count
                    failingPartnerCount  = $failing
                    lastSyncSuccessCount = ($partners.Count - $failing)
                    errorSummary         = if ($failing -gt 0) { "$failing replication partner(s) reported non-zero LastReplicationResult." } else { $null }
                }
            } catch {
                $dcMeta.replicationSummary = [ordered]@{
                    collected            = $false
                    partnerCount         = $null
                    failingPartnerCount  = $null
                    lastSyncSuccessCount = $null
                    errorSummary         = 'Insufficient privileges or replication query failed.'
                }
                Add-CollectionError -Section 'domainController' -Item 'ReplicationPartnerMetadata' -Code 'REPLICATION_READ_ERROR' -Message $_.Exception.Message
            }
        }
    } catch {
        Add-CollectionError -Section 'domain' -Item 'Get-ADDomain' -Code 'AD_QUERY_ERROR' -Message $_.Exception.Message
    }
}

# ==============================================================================
# MODULE 1: ad_domain_password_fgpp (modules.passwordPolicy)
# ==============================================================================
$passwordPolicySection = [ordered]@{
    status                = 'uncollected'
    defaultDomainPolicy   = $null
    fineGrainedPolicies   = @()
    psoQuerySucceeded     = $false
    psoTruncated          = $false
    gpoDefaultDomainPolicy = $null
}

if ($adModuleAvailable -and -not (Test-RuntimeExceeded)) {
    try {
        $ddpp = Get-ADDefaultDomainPasswordPolicy -ErrorAction Stop
        $passwordPolicySection.defaultDomainPolicy = [ordered]@{
            minPasswordLength           = [int]$ddpp.MinPasswordLength
            passwordHistoryCount        = [int]$ddpp.PasswordHistoryCount
            complexityEnabled           = [bool]$ddpp.ComplexityEnabled
            reversibleEncryptionEnabled = [bool]$ddpp.ReversibleEncryptionEnabled
            maxPasswordAgeDays          = if ($null -ne $ddpp.MaxPasswordAge) { [Math]::Round($ddpp.MaxPasswordAge.TotalDays, 1) } else { $null }
            minPasswordAgeDays          = if ($null -ne $ddpp.MinPasswordAge) { [Math]::Round($ddpp.MinPasswordAge.TotalDays, 1) } else { $null }
            lockoutThreshold            = [int]$ddpp.LockoutThreshold
            lockoutDurationMinutes      = if ($null -ne $ddpp.LockoutDuration) { [Math]::Round($ddpp.LockoutDuration.TotalMinutes, 1) } else { $null }
            lockoutObservationMinutes   = if ($null -ne $ddpp.LockoutObservationWindow) { [Math]::Round($ddpp.LockoutObservationWindow.TotalMinutes, 1) } else { $null }
        }
        $passwordPolicySection.status = 'ok'
    } catch {
        Add-CollectionError -Section 'passwordPolicy' -Item 'DefaultDomainPasswordPolicy' -Code 'AD_QUERY_ERROR' -Message $_.Exception.Message
    }

    try {
        $psos = @(Get-ADFineGrainedPasswordPolicy -Filter * -ErrorAction Stop)
        $passwordPolicySection.psoQuerySucceeded = $true
        if ($psos.Count -gt 100) {
            $passwordPolicySection.psoTruncated = $true
            $null = $truncatedSections.Add('passwordPolicy.fineGrainedPolicies')
            $psos = @($psos | Select-Object -First 100)
        }
        $psoList = New-Object System.Collections.ArrayList
        foreach ($p in $psos) {
            $appliesTo = @($p.AppliesTo | Select-Object -First 25 | ForEach-Object {
                if ($_ -match '^CN=([^,]+),') { $Matches[1] } else { [string]$_ }
            })
            $null = $psoList.Add([ordered]@{
                name                        = [string]$p.Name
                precedence                  = [int]$p.Precedence
                minPasswordLength           = [int]$p.MinPasswordLength
                passwordHistoryCount        = [int]$p.PasswordHistoryCount
                complexityEnabled           = [bool]$p.ComplexityEnabled
                reversibleEncryptionEnabled = [bool]$p.ReversibleEncryptionEnabled
                maxPasswordAgeDays          = if ($null -ne $p.MaxPasswordAge) { [Math]::Round($p.MaxPasswordAge.TotalDays, 1) } else { $null }
                minPasswordAgeDays          = if ($null -ne $p.MinPasswordAge) { [Math]::Round($p.MinPasswordAge.TotalDays, 1) } else { $null }
                lockoutThreshold            = [int]$p.LockoutThreshold
                lockoutDurationMinutes      = if ($null -ne $p.LockoutDuration) { [Math]::Round($p.LockoutDuration.TotalMinutes, 1) } else { $null }
                lockoutObservationMinutes   = if ($null -ne $p.LockoutObservationWindow) { [Math]::Round($p.LockoutObservationWindow.TotalMinutes, 1) } else { $null }
                appliesToCount              = @($p.AppliesTo).Count
                appliesToPrincipals         = $appliesTo
            })
        }
        $passwordPolicySection.fineGrainedPolicies = @($psoList)
    } catch {
        $passwordPolicySection.psoQuerySucceeded = $false
        Add-CollectionError -Section 'passwordPolicy' -Item 'FineGrainedPasswordPolicies' -Code 'INSUFFICIENT_PERMISSIONS_OR_UNSUPPORTED' -Message $_.Exception.Message
    }

    # Optional read-only SYSVOL Default Domain Policy GptTmpl.inf check for conflict detection
    try {
        $sysvolGpt = "\\$($domainMeta.dnsRoot)\SYSVOL\$($domainMeta.dnsRoot)\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
        if (Test-Path -LiteralPath $sysvolGpt) {
            $lines = Get-Content -LiteralPath $sysvolGpt -TotalCount 200 -ErrorAction Stop
            $gpoMap = @{}
            foreach ($line in $lines) {
                if ($line -match '^\s*(MinimumPasswordLength|PasswordComplexity|PasswordHistorySize|ClearTextPassword|LockoutBadCount|ResetLockoutCount|LockoutDuration)\s*=\s*(-?\d+)') {
                    $gpoMap[$Matches[1]] = [int]$Matches[2]
                }
            }
            if ($gpoMap.Count -gt 0) {
                $passwordPolicySection.gpoDefaultDomainPolicy = [ordered]@{
                    collected                   = $true
                    minPasswordLength           = $gpoMap['MinimumPasswordLength']
                    complexityEnabled           = if ($gpoMap.ContainsKey('PasswordComplexity')) { $gpoMap['PasswordComplexity'] -eq 1 } else { $null }
                    passwordHistoryCount        = $gpoMap['PasswordHistorySize']
                    reversibleEncryptionEnabled = if ($gpoMap.ContainsKey('ClearTextPassword')) { $gpoMap['ClearTextPassword'] -eq 1 } else { $null }
                    lockoutThreshold            = $gpoMap['LockoutBadCount']
                }
            }
        }
    } catch {
        Add-CollectionError -Section 'passwordPolicy' -Item 'DefaultDomainPolicyGPO' -Code 'GPO_READ_ERROR' -Message $_.Exception.Message
    }
}

# ==============================================================================
# MODULE 2: ad_privileged_group_hygiene (modules.privilegedGroups)
# ==============================================================================
$privilegedGroupsSection = [ordered]@{
    status                 = 'uncollected'
    groups                 = @()
    protectedUsersGroup    = $null
    orphanedAdminCountUsers = @()
    orphanedAdminCountTruncated = $false
    totalMembersCollected  = 0
    membersTruncated       = $false
}

if ($adModuleAvailable -and -not (Test-RuntimeExceeded)) {
    $targetGroups = @(
        'Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators',
        'Account Operators', 'Backup Operators', 'Server Operators', 'Print Operators', 'DnsAdmins'
    )
    $protectedUsersSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    try {
        $puMembers = @(Get-ADGroupMember -Identity 'Protected Users' -Recursive -ErrorAction Stop | Select-Object -First $MaxRecordsPerCategory)
        foreach ($pm in $puMembers) { $null = $protectedUsersSet.Add([string]$pm.SamAccountName) }
        $privilegedGroupsSection.protectedUsersGroup = [ordered]@{
            exists      = $true
            memberCount = $puMembers.Count
        }
    } catch {
        $privilegedGroupsSection.protectedUsersGroup = [ordered]@{
            exists      = $false
            memberCount = 0
        }
        Add-CollectionError -Section 'privilegedGroups' -Item 'ProtectedUsers' -Code 'GROUP_QUERY_ERROR' -Message $_.Exception.Message
    }

    $groupResults = New-Object System.Collections.ArrayList
    $seenPrivilegedSams = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $totalCollected = 0

    foreach ($grpName in $targetGroups) {
        if (Test-RuntimeExceeded) {
            $privilegedGroupsSection.membersTruncated = $true
            $null = $truncatedSections.Add('privilegedGroups.runtime_limit')
            break
        }
        try {
            $grpObj = Get-ADGroup -Identity $grpName -ErrorAction Stop
            $directMembers = @(Get-ADGroupMember -Identity $grpObj -ErrorAction Stop)
            $directSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
            $nestedGroupNames = New-Object System.Collections.ArrayList
            foreach ($dm in $directMembers) {
                $null = $directSet.Add([string]$dm.DistinguishedName)
                if ($dm.objectClass -eq 'group') { $null = $nestedGroupNames.Add([string]$dm.SamAccountName) }
            }
            $recursiveMembers = @(Get-ADGroupMember -Identity $grpObj -Recursive -ErrorAction Stop)
            $memberRows = New-Object System.Collections.ArrayList
            foreach ($rm in $recursiveMembers) {
                if ($totalCollected -ge $MaxRecordsPerCategory) {
                    $privilegedGroupsSection.membersTruncated = $true
                    $null = $truncatedSections.Add('privilegedGroups.groups')
                    break
                }
                $totalCollected++
                $sam = [string]$rm.SamAccountName
                $null = $seenPrivilegedSams.Add($sam)
                $enabled = $null
                $pwdNeverExpires = $null
                $hasSpn = $false
                $adminCount = $null
                $accountNotDelegated = $null
                if ($rm.objectClass -eq 'user') {
                    try {
                        $u = Get-ADUser -Identity $rm.DistinguishedName -Properties Enabled, PasswordNeverExpires, ServicePrincipalName, adminCount, AccountNotDelegated -ErrorAction Stop
                        $enabled = [bool]$u.Enabled
                        $pwdNeverExpires = [bool]$u.PasswordNeverExpires
                        $hasSpn = (@($u.ServicePrincipalName).Count -gt 0)
                        $adminCount = if ($null -ne $u.adminCount) { [int]$u.adminCount } else { 0 }
                        $accountNotDelegated = [bool]$u.AccountNotDelegated
                    } catch {}
                }
                $null = $memberRows.Add([ordered]@{
                    samAccountName      = $sam
                    objectClass         = [string]$rm.objectClass
                    enabled             = $enabled
                    isNested            = (-not $directSet.Contains([string]$rm.DistinguishedName))
                    inProtectedUsers    = $protectedUsersSet.Contains($sam)
                    isServiceLike       = ($hasSpn -or ($sam -match '^(svc|service|app|sql|backup)[-_]'))
                    passwordNeverExpires = $pwdNeverExpires
                    adminCount          = $adminCount
                    accountNotDelegated = $accountNotDelegated
                })
            }
            $null = $groupResults.Add([ordered]@{
                name              = $grpName
                present           = $true
                directMemberCount = $directMembers.Count
                effectiveMemberCount = $recursiveMembers.Count
                nestedGroups      = @($nestedGroupNames)
                members           = @($memberRows)
            })
        } catch {
            # Schema Admins / Enterprise Admins only exist in forest root domain
            if ($grpName -in @('Enterprise Admins', 'Schema Admins')) {
                $null = $groupResults.Add([ordered]@{
                    name                 = $grpName
                    present              = $false
                    directMemberCount    = 0
                    effectiveMemberCount = 0
                    nestedGroups         = @()
                    members              = @()
                })
            } else {
                Add-CollectionError -Section 'privilegedGroups' -Item $grpName -Code 'GROUP_READ_ERROR' -Message $_.Exception.Message
            }
        }
    }

    $privilegedGroupsSection.groups = @($groupResults)
    $privilegedGroupsSection.totalMembersCollected = $totalCollected

    # Bounded orphaned adminCount=1 check
    try {
        $adminCountUsers = @(Get-ADUser -LDAPFilter '(adminCount=1)' -Properties Enabled, adminCount -ResultSetSize ($MaxRecordsPerCategory + 1) -ErrorAction Stop)
        if ($adminCountUsers.Count -gt $MaxRecordsPerCategory) {
            $privilegedGroupsSection.orphanedAdminCountTruncated = $true
            $null = $truncatedSections.Add('privilegedGroups.orphanedAdminCountUsers')
            $adminCountUsers = @($adminCountUsers | Select-Object -First $MaxRecordsPerCategory)
        }
        $orphans = New-Object System.Collections.ArrayList
        foreach ($acu in $adminCountUsers) {
            if (-not $seenPrivilegedSams.Contains([string]$acu.SamAccountName) -and [string]$acu.SamAccountName -ne 'krbtgt') {
                $null = $orphans.Add([ordered]@{
                    samAccountName = [string]$acu.SamAccountName
                    enabled        = [bool]$acu.Enabled
                    adminCount     = [int]$acu.adminCount
                })
            }
        }
        $privilegedGroupsSection.orphanedAdminCountUsers = @($orphans)
    } catch {
        Add-CollectionError -Section 'privilegedGroups' -Item 'OrphanedAdminCount' -Code 'AD_QUERY_ERROR' -Message $_.Exception.Message
    }
    $privilegedGroupsSection.status = 'ok'
}

# ==============================================================================
# MODULE 3: ad_kerberos_delegation_posture (modules.kerberosDelegation)
# ==============================================================================
$kerberosDelegationSection = [ordered]@{
    status                      = 'uncollected'
    unconstrainedDelegation     = @()
    constrainedDelegation       = @()
    rbcdTargets                 = @()
    tier0DelegatableAccounts    = @()
    truncated                   = $false
}

if ($adModuleAvailable -and -not (Test-RuntimeExceeded)) {
    try {
        # 1. Unconstrained Delegation (UAC bit 0x80000 = 524288)
        $unconstrained = @(Get-ADObject -LDAPFilter '(&(userAccountControl:1.2.840.113556.1.4.803:=524288)(!(primaryGroupID=516)))' -Properties samAccountName, userAccountControl, objectClass, primaryGroupID -ResultSetSize ($MaxRecordsPerCategory + 1) -ErrorAction Stop)
        if ($unconstrained.Count -gt $MaxRecordsPerCategory) {
            $kerberosDelegationSection.truncated = $true
            $null = $truncatedSections.Add('kerberosDelegation.unconstrainedDelegation')
            $unconstrained = @($unconstrained | Select-Object -First $MaxRecordsPerCategory)
        }
        $kerberosDelegationSection.unconstrainedDelegation = @($unconstrained | ForEach-Object {
            $uac = if ($null -ne $_.userAccountControl) { [int]$_.userAccountControl } else { 0 }
            [ordered]@{
                samAccountName   = [string]$_.samAccountName
                objectClass      = [string]$_.objectClass
                enabled          = (($uac -band 2) -eq 0)
                isDomainController = ($_.primaryGroupID -eq 516 -or $_.primaryGroupID -eq 521)
            }
        })

        # 2. Constrained Delegation (msDS-AllowedToDelegateTo present)
        $constrained = @(Get-ADObject -LDAPFilter '(msDS-AllowedToDelegateTo=*)' -Properties samAccountName, userAccountControl, objectClass, msDS-AllowedToDelegateTo -ResultSetSize ($MaxRecordsPerCategory + 1) -ErrorAction Stop)
        if ($constrained.Count -gt $MaxRecordsPerCategory) {
            $kerberosDelegationSection.truncated = $true
            $null = $truncatedSections.Add('kerberosDelegation.constrainedDelegation')
            $constrained = @($constrained | Select-Object -First $MaxRecordsPerCategory)
        }
        $kerberosDelegationSection.constrainedDelegation = @($constrained | ForEach-Object {
            $uac = if ($null -ne $_.userAccountControl) { [int]$_.userAccountControl } else { 0 }
            [ordered]@{
                samAccountName     = [string]$_.samAccountName
                objectClass        = [string]$_.objectClass
                enabled            = (($uac -band 2) -eq 0)
                protocolTransition = (($uac -band 16777216) -ne 0) # TRUSTED_TO_AUTH_FOR_DELEGATION (0x1000000)
                allowedTargets     = @($_.'msDS-AllowedToDelegateTo' | Select-Object -First 20 | ForEach-Object { [string]$_ })
            }
        })

        # 3. Resource-Based Constrained Delegation (msDS-AllowedToActOnBehalfOfOtherIdentity)
        $rbcd = @(Get-ADObject -LDAPFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' -Properties samAccountName, userAccountControl, objectClass, primaryGroupID -ResultSetSize ($MaxRecordsPerCategory + 1) -ErrorAction Stop)
        if ($rbcd.Count -gt $MaxRecordsPerCategory) {
            $kerberosDelegationSection.truncated = $true
            $null = $truncatedSections.Add('kerberosDelegation.rbcdTargets')
            $rbcd = @($rbcd | Select-Object -First $MaxRecordsPerCategory)
        }
        $kerberosDelegationSection.rbcdTargets = @($rbcd | ForEach-Object {
            $uac = if ($null -ne $_.userAccountControl) { [int]$_.userAccountControl } else { 0 }
            [ordered]@{
                samAccountName     = [string]$_.samAccountName
                objectClass        = [string]$_.objectClass
                enabled            = (($uac -band 2) -eq 0)
                isDomainController = ($_.primaryGroupID -eq 516 -or $_.primaryGroupID -eq 521)
                hasRbcdDescriptor  = $true
            }
        })

        # 4. Tier-0 accounts missing NOT_DELEGATED (from privilegedGroups collection)
        $t0Deleg = New-Object System.Collections.ArrayList
        foreach ($grp in $privilegedGroupsSection.groups) {
            if ($grp.name -in @('Domain Admins', 'Enterprise Admins', 'Schema Admins')) {
                foreach ($m in $grp.members) {
                    if ($m.objectClass -eq 'user' -and $m.enabled -eq $true -and $m.accountNotDelegated -eq $false -and $m.inProtectedUsers -eq $false) {
                        $null = $t0Deleg.Add([ordered]@{
                            samAccountName = $m.samAccountName
                            group          = $grp.name
                            enabled        = $true
                            accountNotDelegated = $false
                            inProtectedUsers    = $false
                        })
                    }
                }
            }
        }
        $kerberosDelegationSection.tier0DelegatableAccounts = @($t0Deleg | Select-Object -First 100)
        $kerberosDelegationSection.status = 'ok'
    } catch {
        Add-CollectionError -Section 'kerberosDelegation' -Item 'DelegationQueries' -Code 'AD_QUERY_ERROR' -Message $_.Exception.Message
    }
}

# ==============================================================================
# MODULE 4: ad_kerberoasting_asrep_exposure (modules.kerberosExposure)
# ==============================================================================
$kerberosExposureSection = [ordered]@{
    status               = 'uncollected'
    asRepRoastableUsers  = @()
    spnUserAccounts      = @()
    gmsaAccountCount     = 0
    kerberosPolicy       = $null
    truncated            = $false
}

if ($adModuleAvailable -and -not (Test-RuntimeExceeded)) {
    try {
        # 1. DONT_REQ_PREAUTH (UAC bit 0x400000 = 4194304)
        $asrep = @(Get-ADUser -LDAPFilter '(userAccountControl:1.2.840.113556.1.4.803:=4194304)' -Properties Enabled, adminCount, msDS-SupportedEncryptionTypes -ResultSetSize ($MaxRecordsPerCategory + 1) -ErrorAction Stop)
        if ($asrep.Count -gt $MaxRecordsPerCategory) {
            $kerberosExposureSection.truncated = $true
            $null = $truncatedSections.Add('kerberosExposure.asRepRoastableUsers')
            $asrep = @($asrep | Select-Object -First $MaxRecordsPerCategory)
        }
        $kerberosExposureSection.asRepRoastableUsers = @($asrep | ForEach-Object {
            [ordered]@{
                samAccountName            = [string]$_.SamAccountName
                enabled                   = [bool]$_.Enabled
                isPrivileged              = ($_.adminCount -eq 1)
                supportedEncryptionTypes  = if ($null -ne $_.'msDS-SupportedEncryptionTypes') { [int]$_.'msDS-SupportedEncryptionTypes' } else { 0 }
            }
        })

        # 2. User accounts with ServicePrincipalName (never requests tickets!)
        $spnUsers = @(Get-ADUser -LDAPFilter '(servicePrincipalName=*)' -Properties Enabled, adminCount, ServicePrincipalName, msDS-SupportedEncryptionTypes, PasswordLastSet, PasswordNeverExpires, objectClass -ResultSetSize ($MaxRecordsPerCategory + 1) -ErrorAction Stop)
        if ($spnUsers.Count -gt $MaxRecordsPerCategory) {
            $kerberosExposureSection.truncated = $true
            $null = $truncatedSections.Add('kerberosExposure.spnUserAccounts')
            $spnUsers = @($spnUsers | Select-Object -First $MaxRecordsPerCategory)
        }
        $nowUtc = (Get-Date).ToUniversalTime()
        $kerberosExposureSection.spnUserAccounts = @($spnUsers | ForEach-Object {
            $pwdAge = $null
            if ($null -ne $_.PasswordLastSet) {
                $pwdAge = [Math]::Max(0, [int][Math]::Floor(($nowUtc - $_.PasswordLastSet.ToUniversalTime()).TotalDays))
            }
            $svcClasses = @($_.ServicePrincipalName | ForEach-Object { ([string]$_).Split('/')[0] } | Select-Object -Unique -First 10)
            $isGmsa = ($_.objectClass -contains 'msDS-GroupManagedServiceAccount' -or $_.objectClass -contains 'msDS-ManagedServiceAccount')
            [ordered]@{
                samAccountName           = [string]$_.SamAccountName
                enabled                  = [bool]$_.Enabled
                isPrivileged             = ($_.adminCount -eq 1)
                isKrbtgt                 = ([string]$_.SamAccountName -ieq 'krbtgt')
                isGmsa                   = $isGmsa
                spnCount                 = @($_.ServicePrincipalName).Count
                spnServiceClasses        = $svcClasses
                supportedEncryptionTypes = if ($null -ne $_.'msDS-SupportedEncryptionTypes') { [int]$_.'msDS-SupportedEncryptionTypes' } else { 0 }
                pwdAgeDays               = $pwdAge
                passwordNeverExpires     = [bool]$_.PasswordNeverExpires
            }
        })

        # 3. Count gMSA accounts in domain
        try {
            $gmsas = @(Get-ADServiceAccount -Filter * -ResultSetSize 500 -ErrorAction Stop)
            $kerberosExposureSection.gmsaAccountCount = $gmsas.Count
        } catch {
            $kerberosExposureSection.gmsaAccountCount = 0
        }

        # 4. Domain Kerberos policy from Default Domain Policy GptTmpl.inf (read-only)
        try {
            $sysvolGpt = "\\$($domainMeta.dnsRoot)\SYSVOL\$($domainMeta.dnsRoot)\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
            if (Test-Path -LiteralPath $sysvolGpt) {
                $lines = Get-Content -LiteralPath $sysvolGpt -TotalCount 250 -ErrorAction Stop
                $krbMap = @{}
                foreach ($line in $lines) {
                    if ($line -match '^\s*(MaxTicketAge|MaxRenewAge|MaxServiceAge|MaxClockSkew|TicketValidateClient)\s*=\s*(\d+)') {
                        $krbMap[$Matches[1]] = [int]$Matches[2]
                    }
                }
                if ($krbMap.Count -gt 0) {
                    $kerberosExposureSection.kerberosPolicy = [ordered]@{
                        collected              = $true
                        maxTicketAgeHours      = $krbMap['MaxTicketAge']
                        maxRenewAgeDays        = $krbMap['MaxRenewAge']
                        maxServiceAgeMinutes   = $krbMap['MaxServiceAge']
                        maxClockSkewMinutes    = $krbMap['MaxClockSkew']
                        ticketValidateClient   = if ($krbMap.ContainsKey('TicketValidateClient')) { $krbMap['TicketValidateClient'] -eq 1 } else { $null }
                    }
                }
            }
        } catch {}

        $kerberosExposureSection.status = 'ok'
    } catch {
        Add-CollectionError -Section 'kerberosExposure' -Item 'KerberosExposureQueries' -Code 'AD_QUERY_ERROR' -Message $_.Exception.Message
    }
}

# ==============================================================================
# MODULE 5: ad_ldap_signing_channel_binding (modules.ldapHardening)
# ==============================================================================
$ldapHardeningSection = [ordered]@{
    status                 = 'uncollected'
    executedOnDc           = $isDomainController
    ntdsRegistry           = $null
    gpoDomainControllerPolicy = $null
    dsHeuristics           = $null
    anonymousLdapAllowed   = $null
    ldapsCertificates      = @()
    ldapAuditDiagnostics   = $null
}

if (-not (Test-RuntimeExceeded)) {
    if ($isDomainController) {
        $ntdsParamsPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
        $ntdsDiagPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics'
        $ldapHardeningSection.ntdsRegistry = [ordered]@{
            collected                 = $true
            ldapServerIntegrity       = Get-RegistryValueSafe -Path $ntdsParamsPath -Name 'LDAPServerIntegrity'
            ldapEnforceChannelBinding = Get-RegistryValueSafe -Path $ntdsParamsPath -Name 'LdapEnforceChannelBinding'
        }
        $ldapHardeningSection.ldapAuditDiagnostics = [ordered]@{
            collected            = $true
            ldapInterfaceEvents  = Get-RegistryValueSafe -Path $ntdsDiagPath -Name '16 LDAP Interface Events'
            fieldEngineering     = Get-RegistryValueSafe -Path $ntdsDiagPath -Name '15 Field Engineering'
        }

        # Public-only LDAPS Server Authentication certificate metadata (NEVER private keys)
        try {
            $certs = @(Get-ChildItem -Path 'Cert:\LocalMachine\My' -ErrorAction Stop | Select-Object -First 20)
            $certList = New-Object System.Collections.ArrayList
            foreach ($c in $certs) {
                $hasServerAuth = $false
                foreach ($ext in $c.Extensions) {
                    if ($ext.Oid.Value -eq '2.5.29.37' -and $ext.Format($false) -match '1\.3\.6\.1\.5\.5\.7\.3\.1|Server Authentication') {
                        $hasServerAuth = $true
                    }
                }
                if ($hasServerAuth) {
                    $null = $certList.Add([ordered]@{
                        thumbprint         = [string]$c.Thumbprint
                        subject            = [string]$c.Subject
                        issuer             = [string]$c.Issuer
                        notBefore          = $c.NotBefore.ToUniversalTime().ToString('o')
                        notAfter           = $c.NotAfter.ToUniversalTime().ToString('o')
                        selfSigned         = ([string]$c.Subject -eq [string]$c.Issuer)
                        hasServerAuthEku   = $true
                        signatureAlgorithm = [string]$c.SignatureAlgorithm.FriendlyName
                    })
                }
            }
            $ldapHardeningSection.ldapsCertificates = @($certList)
        } catch {
            Add-CollectionError -Section 'ldapHardening' -Item 'LDAPS_Certificates' -Code 'CERT_STORE_READ_ERROR' -Message $_.Exception.Message
        }
        $ldapHardeningSection.status = 'ok'
    } else {
        Add-CollectionError -Section 'ldapHardening' -Item 'NTDS_Registry' -Code 'NOT_EXECUTED_ON_DC' -Message 'Collector did not execute on a Domain Controller; local NTDS LDAP signing, channel binding, and LDAPS certificate metadata cannot be verified from a member host.'
    }

    # Read dsHeuristics from AD Configuration partition (read-only)
    if ($adModuleAvailable) {
        try {
            $rootDse = Get-ADRootDSE -ErrorAction Stop
            $dsDn = "CN=Directory Service,CN=Windows NT,CN=Services,$($rootDse.configurationNamingContext)"
            $dsObj = Get-ADObject -Identity $dsDn -Properties dSHeuristics -ErrorAction Stop
            $heur = if ($null -ne $dsObj.dSHeuristics) { [string]$dsObj.dSHeuristics } else { '' }
            $ldapHardeningSection.dsHeuristics = $heur
            $ldapHardeningSection.anonymousLdapAllowed = ($heur.Length -ge 7 -and $heur.Substring(6, 1) -eq '2')
            if ($ldapHardeningSection.status -eq 'uncollected') { $ldapHardeningSection.status = 'partial' }
        } catch {
            Add-CollectionError -Section 'ldapHardening' -Item 'dsHeuristics' -Code 'AD_QUERY_ERROR' -Message $_.Exception.Message
        }
    }

    # Optional read-only Default Domain Controllers Policy GPO cross-check
    try {
        $ddcpGpt = "\\$($domainMeta.dnsRoot)\SYSVOL\$($domainMeta.dnsRoot)\Policies\{6AC1786C-016F-11D2-945F-00C04fB984F9}\MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
        if (Test-Path -LiteralPath $ddcpGpt) {
            $lines = Get-Content -LiteralPath $ddcpGpt -TotalCount 250 -ErrorAction Stop
            $gpoIntegrity = $null
            $gpoBinding = $null
            foreach ($line in $lines) {
                if ($line -match 'LDAPServerIntegrity\s*=\s*\d+,(\d+)') { $gpoIntegrity = [int]$Matches[1] }
                if ($line -match 'LdapEnforceChannelBinding\s*=\s*\d+,(\d+)') { $gpoBinding = [int]$Matches[1] }
            }
            if ($null -ne $gpoIntegrity -or $null -ne $gpoBinding) {
                $ldapHardeningSection.gpoDomainControllerPolicy = [ordered]@{
                    collected                 = $true
                    ldapServerIntegrity       = $gpoIntegrity
                    ldapEnforceChannelBinding = $gpoBinding
                }
            }
        }
    } catch {}
}

# ==============================================================================
# MODULE 6: ad_adcs_certificate_templates (modules.adcsTemplates)
# ==============================================================================
$adcsTemplatesSection = [ordered]@{
    status                      = 'uncollected'
    adcsPresent                 = $null
    configurationQuerySucceeded = $false
    enterpriseCas               = @()
    templates                   = @()
    truncated                   = $false
}

if ($adModuleAvailable -and -not (Test-RuntimeExceeded)) {
    try {
        $rootDse = Get-ADRootDSE -ErrorAction Stop
        $pkiBase = "CN=Public Key Services,CN=Services,$($rootDse.configurationNamingContext)"
        $esBase = "CN=Enrollment Services,$pkiBase"
        $tplBase = "CN=Certificate Templates,$pkiBase"

        $caObjects = @(Get-ADObject -SearchBase $esBase -SearchScope OneLevel -LDAPFilter '(objectClass=pKIEnrollmentService)' -Properties cn, dNSHostName, certificateTemplates -ResultSetSize 50 -ErrorAction Stop)
        $publishedNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        $caList = New-Object System.Collections.ArrayList

        $localStrongBinding = Get-RegistryValueSafe -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc' -Name 'StrongCertificateBindingEnforcement'

        foreach ($ca in $caObjects) {
            $caTplList = @($ca.certificateTemplates | ForEach-Object { [string]$_ })
            foreach ($tn in $caTplList) { $null = $publishedNames.Add($tn) }
            $caName = [string]$ca.cn
            $caDns = [string]$ca.dNSHostName
            $isLocalCa = ($caDns -ieq $hostName -or $caDns -ieq $env:COMPUTERNAME)

            $editSan = $null
            $editRaw = $null
            $webEnabled = $null
            $webHttps = $null
            $webEpa = $null
            if ($isLocalCa) {
                $editRawVal = Get-RegistryValueSafe -Path "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$caName\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy" -Name 'EditFlags'
                if ($null -ne $editRawVal) {
                    $editRaw = [int]$editRawVal
                    $editSan = (($editRaw -band 0x40000) -ne 0) # EDITF_ATTRIBUTESUBJECTALTNAME2
                }
            } else {
                $null = $unsupportedAreas.Add("adcs_ca_host_registry:$caDns")
            }

            $null = $caList.Add([ordered]@{
                name                        = $caName
                dnsHostName                 = $caDns
                editFlagsSanEnabled         = $editSan
                editFlagsRaw                = $editRaw
                webEnrollmentEnabled        = $webEnabled
                webEnrollmentHttpsOnly      = $webHttps
                webEnrollmentEpaEnabled     = $webEpa
                strongCertBindingMode       = if ($null -ne $localStrongBinding) { [int]$localStrongBinding } else { $null }
                weakCaPermissionsPrincipals = @()
                caAclCollected              = $false
            })
        }

        $tplObjects = @(Get-ADObject -SearchBase $tplBase -SearchScope OneLevel -LDAPFilter '(objectClass=pKICertificateTemplate)' -Properties cn, displayName, 'msPKI-Template-Schema-Version', 'msPKI-Certificate-Name-Flag', 'msPKI-Enrollment-Flag', 'msPKI-RA-Signature', pKIExtendedKeyUsage, nTSecurityDescriptor -ResultSetSize ($MaxRecordsPerCategory + 1) -ErrorAction Stop)
        if ($tplObjects.Count -gt $MaxRecordsPerCategory) {
            $adcsTemplatesSection.truncated = $true
            $null = $truncatedSections.Add('adcsTemplates.templates')
            $tplObjects = @($tplObjects | Select-Object -First $MaxRecordsPerCategory)
        }

        $lowPrivPattern = '^(Authenticated Users|Everyone|BUILTIN\\Users|.+\\Domain Users|.+\\Domain Computers|NT AUTHORITY\\Authenticated Users)$'
        $writeRightsMask = [System.DirectoryServices.ActiveDirectoryRights]::WriteProperty -bor [System.DirectoryServices.ActiveDirectoryRights]::WriteDacl -bor [System.DirectoryServices.ActiveDirectoryRights]::WriteOwner -bor [System.DirectoryServices.ActiveDirectoryRights]::GenericAll -bor [System.DirectoryServices.ActiveDirectoryRights]::GenericWrite

        $tplList = New-Object System.Collections.ArrayList
        foreach ($tpl in $tplObjects) {
            $tName = [string]$tpl.cn
            $nameFlag = if ($null -ne $tpl.'msPKI-Certificate-Name-Flag') { [long]$tpl.'msPKI-Certificate-Name-Flag' } else { 0 }
            $enrollFlag = if ($null -ne $tpl.'msPKI-Enrollment-Flag') { [long]$tpl.'msPKI-Enrollment-Flag' } else { 0 }
            $raSig = if ($null -ne $tpl.'msPKI-RA-Signature') { [int]$tpl.'msPKI-RA-Signature' } else { 0 }
            $ekus = @($tpl.pKIExtendedKeyUsage | ForEach-Object { [string]$_ })

            $hasAuthEku = ($ekus.Count -eq 0) -or ($ekus -contains '1.3.6.1.5.5.7.3.2') -or ($ekus -contains '1.3.6.1.4.1.311.20.2.2') -or ($ekus -contains '1.3.6.1.5.2.3.4') -or ($ekus -contains '2.5.29.37.0')
            $isAnyOrSubCa = ($ekus.Count -eq 0) -or ($ekus -contains '2.5.29.37.0')
            $isAgent = ($ekus -contains '1.3.6.1.4.1.311.20.2.1')

            $ownerStr = 'Unknown'
            $aclCollected = $false
            $lowPrivEnroll = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
            $lowPrivWrite = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

            if ($null -ne $tpl.nTSecurityDescriptor) {
                $aclCollected = $true
                try { $ownerStr = [string]$tpl.nTSecurityDescriptor.Owner } catch {}
                foreach ($ace in $tpl.nTSecurityDescriptor.Access) {
                    if ($ace.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
                    $idRef = [string]$ace.IdentityReference
                    $rights = $ace.ActiveDirectoryRights
                    if (($rights -band [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight) -ne 0) {
                        $objType = [string]$ace.ObjectType
                        if ($objType -in @('0e10c968-78fb-11d2-90d4-00c04f79dc55', 'a05b8cc2-17bc-4802-a710-e7c15ab866a2', '00000000-0000-0000-0000-000000000000') -and ($idRef -match $lowPrivPattern)) {
                            $null = $lowPrivEnroll.Add($idRef)
                        }
                    }
                    if (($rights -band $writeRightsMask) -ne 0 -and ($idRef -notmatch '(Domain Admins|Enterprise Admins|SYSTEM|Administrators)$')) {
                        $null = $lowPrivWrite.Add($idRef)
                    }
                }
            }

            $null = $tplList.Add([ordered]@{
                name                         = $tName
                displayName                  = if ($tpl.displayName) { [string]$tpl.displayName } else { $tName }
                publishedToCa                = $publishedNames.Contains($tName)
                schemaVersion                = if ($null -ne $tpl.'msPKI-Template-Schema-Version') { [int]$tpl.'msPKI-Template-Schema-Version' } else { $null }
                enrolleeSuppliesSubject      = (($nameFlag -band 1) -ne 0)
                hasClientAuthEku             = $hasAuthEku
                isAnyPurposeOrSubCa          = $isAnyOrSubCa
                isEnrollmentAgent            = $isAgent
                managerApprovalRequired      = (($enrollFlag -band 2) -ne 0)
                authorizedSignaturesRequired = $raSig
                noSecurityExtension          = (($enrollFlag -band 0x80000) -ne 0)
                owner                        = $ownerStr
                aclCollected                 = $aclCollected
                lowPrivEnrollPrincipals      = @($lowPrivEnroll)
                lowPrivWritePrincipals       = @($lowPrivWrite)
            })
        }

        $adcsTemplatesSection.configurationQuerySucceeded = $true
        $adcsTemplatesSection.adcsPresent = ($caList.Count -gt 0 -or $tplList.Count -gt 0)
        $adcsTemplatesSection.enterpriseCas = @($caList)
        $adcsTemplatesSection.templates = @($tplList)
        $adcsTemplatesSection.status = 'ok'
    } catch {
        Add-CollectionError -Section 'adcsTemplates' -Item 'PublicKeyServices' -Code 'ADCS_QUERY_ERROR' -Message $_.Exception.Message
    }
}

# ==============================================================================
# MODULE 7: ad_gpo_permissions_sysvol (modules.gpoSysvol)
# ==============================================================================
$gpoSysvolSection = [ordered]@{
    status                     = 'uncollected'
    gpoQuerySucceeded          = $false
    sysvolAclQuerySucceeded    = $false
    gpoCount                   = 0
    gpos                       = @()
    hardenedUncCollected       = $false
    hardenedUncPaths           = @()
    gppCpasswordScanPerformed  = $false
    gppCpasswordDetectedCount  = 0
    gppCpasswordAffectedGpos   = @()
    truncated                  = $false
}

if ($adModuleAvailable -and -not (Test-RuntimeExceeded)) {
    try {
        $domDn = $adDomain.DistinguishedName
        $policiesDn = "CN=Policies,CN=System,$domDn"
        $dcOuDn = "OU=Domain Controllers,$domDn"

        # Collect gPLink targets on Domain Root, Domain Controllers OU, and Tier-0 OUs (bounded)
        $domainRootLinks = [string](Get-ADObject -Identity $domDn -Properties gPLink -ErrorAction SilentlyContinue).gPLink
        $dcOuLinks = [string](Get-ADObject -Identity $dcOuDn -Properties gPLink -ErrorAction SilentlyContinue).gPLink
        $tier0OuLinks = @((Get-ADOrganizationalUnit -Filter "Name -like '*Tier0*' -or Name -like '*Tier 0*' -or Name -like '*Privileged*' -or Name -like '*Admin*'" -Properties gPLink -ResultSetSize 50 -ErrorAction SilentlyContinue) | ForEach-Object { [string]$_.gPLink }) -join ' '

        $gpoContainers = @(Get-ADObject -SearchBase $policiesDn -SearchScope OneLevel -LDAPFilter '(objectClass=groupPolicyContainer)' -Properties cn, displayName, nTSecurityDescriptor -ResultSetSize ($MaxRecordsPerCategory + 1) -ErrorAction Stop)
        if ($gpoContainers.Count -gt $MaxRecordsPerCategory) {
            $gpoSysvolSection.truncated = $true
            $null = $truncatedSections.Add('gpoSysvol.gpos')
            $gpoContainers = @($gpoContainers | Select-Object -First $MaxRecordsPerCategory)
        }

        $sysvolPoliciesRoot = "\\$($domainMeta.dnsRoot)\SYSVOL\$($domainMeta.dnsRoot)\Policies"
        $sysvolReachable = (Test-Path -LiteralPath $sysvolPoliciesRoot)
        $gpoSysvolSection.sysvolAclQuerySucceeded = $sysvolReachable
        $gpoSysvolSection.gppCpasswordScanPerformed = $sysvolReachable

        $writeRightsMask = [System.DirectoryServices.ActiveDirectoryRights]::WriteProperty -bor [System.DirectoryServices.ActiveDirectoryRights]::WriteDacl -bor [System.DirectoryServices.ActiveDirectoryRights]::WriteOwner -bor [System.DirectoryServices.ActiveDirectoryRights]::GenericAll -bor [System.DirectoryServices.ActiveDirectoryRights]::GenericWrite -bor [System.DirectoryServices.ActiveDirectoryRights]::CreateChild -bor [System.DirectoryServices.ActiveDirectoryRights]::DeleteChild

        $gpoList = New-Object System.Collections.ArrayList
        $cpasswordGpos = New-Object System.Collections.ArrayList

        foreach ($gpc in $gpoContainers) {
            if (Test-RuntimeExceeded) {
                $gpoSysvolSection.truncated = $true
                $null = $truncatedSections.Add('gpoSysvol.runtime_limit')
                break
            }
            $gpoId = [string]$gpc.cn
            $gpoName = if ($gpc.displayName) { [string]$gpc.displayName } else { $gpoId }
            $linksDom = $domainRootLinks -match [regex]::Escape($gpoId)
            $linksDc = $dcOuLinks -match [regex]::Escape($gpoId)
            $linksT0 = $tier0OuLinks -match [regex]::Escape($gpoId)

            $ownerStr = 'Unknown'
            $aclOk = $false
            $nonT0Edit = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
            $nonT0Dacl = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
            $sysvolWeak = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

            if ($null -ne $gpc.nTSecurityDescriptor) {
                $aclOk = $true
                try { $ownerStr = [string]$gpc.nTSecurityDescriptor.Owner } catch {}
                foreach ($ace in $gpc.nTSecurityDescriptor.Access) {
                    if ($ace.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
                    $idRef = [string]$ace.IdentityReference
                    if ($idRef -match '(Domain Admins|Enterprise Admins|Schema Admins|Domain Controllers|Enterprise Domain Controllers|SYSTEM|Administrators)$') { continue }
                    if (($ace.ActiveDirectoryRights -band ([System.DirectoryServices.ActiveDirectoryRights]::WriteDacl -bor [System.DirectoryServices.ActiveDirectoryRights]::WriteOwner)) -ne 0) {
                        $null = $nonT0Dacl.Add($idRef)
                    } elseif (($ace.ActiveDirectoryRights -band $writeRightsMask) -ne 0) {
                        $null = $nonT0Edit.Add($idRef)
                    }
                }
            }

            $gppHit = $false
            if ($sysvolReachable) {
                $gpoDir = Join-Path $sysvolPoliciesRoot $gpoId
                if (Test-Path -LiteralPath $gpoDir) {
                    try {
                        $dirItem = Get-Item -LiteralPath $gpoDir -ErrorAction Stop
                        if (($dirItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) {
                            $ntfsAcl = Get-Acl -LiteralPath $gpoDir -ErrorAction Stop
                            foreach ($ace in $ntfsAcl.Access) {
                                if ($ace.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
                                $idRef = [string]$ace.IdentityReference
                                if ($idRef -match '(Domain Admins|Enterprise Admins|Domain Controllers|Enterprise Domain Controllers|SYSTEM|Administrators|CREATOR OWNER)$') { continue }
                                if (($ace.FileSystemRights -band ([System.Security.AccessControl.FileSystemRights]::Write -bor [System.Security.AccessControl.FileSystemRights]::Modify -bor [System.Security.AccessControl.FileSystemRights]::FullControl -bor [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor [System.Security.AccessControl.FileSystemRights]::TakeOwnership)) -ne 0) {
                                    $null = $sysvolWeak.Add($idRef)
                                }
                            }

                            # Boolean-only scan of GPP Preferences XMLs (NEVER stores or outputs cpassword value)
                            $xmlFiles = @(Get-ChildItem -LiteralPath $gpoDir -Filter '*.xml' -Recurse -Depth 5 -File -ErrorAction SilentlyContinue | Where-Object { ($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0 -and $_.Length -le 524288 } | Select-Object -First 40)
                            foreach ($xf in $xmlFiles) {
                                $hasCpwd = $null -ne (Select-String -LiteralPath $xf.FullName -Pattern '\bcpassword\s*=' -Quiet -ErrorAction SilentlyContinue)
                                if ($hasCpwd) {
                                    $gppHit = $true
                                    break
                                }
                            }
                        }
                    } catch {}
                }
            }
            if ($gppHit) { $null = $cpasswordGpos.Add($gpoName) }

            $null = $gpoList.Add([ordered]@{
                id                         = $gpoId
                displayName                = $gpoName
                owner                      = $ownerStr
                linksToDomainRoot          = $linksDom
                linksToDomainControllersOu = $linksDc
                linksToTier0Ou             = $linksT0
                linksToStandardOuOnly      = (-not ($linksDom -or $linksDc -or $linksT0))
                nonTier0EditPrincipals     = @($nonT0Edit)
                nonTier0WriteDaclPrincipals = @($nonT0Dacl)
                sysvolAclWeakPrincipals    = @($sysvolWeak)
                aclCollected               = $aclOk
                gppCpasswordDetected       = $gppHit
            })
        }

        # Read-only Hardened UNC Paths registry policy inspection on local DC/host
        $hardenedUncList = New-Object System.Collections.ArrayList
        $hpPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths'
        if (Test-Path -LiteralPath $hpPath) {
            try {
                $props = Get-ItemProperty -LiteralPath $hpPath -ErrorAction Stop
                foreach ($p in $props.PSObject.Properties) {
                    if ($p.Name -like 'PS*') { continue }
                    $valStr = [string]$p.Value
                    $null = $hardenedUncList.Add([ordered]@{
                        path              = [string]$p.Name
                        requireMutualAuth = ($valStr -match 'RequireMutualAuthentication\s*=\s*1')
                        requireIntegrity  = ($valStr -match 'RequireIntegrity\s*=\s*1')
                        requirePrivacy    = ($valStr -match 'RequirePrivacy\s*=\s*1')
                        configuredByGpo   = 'Local/Applied Policy Registry'
                    })
                }
                $gpoSysvolSection.hardenedUncCollected = ($hardenedUncList.Count -gt 0)
            } catch {}
        }

        $gpoSysvolSection.gpoQuerySucceeded = $true
        $gpoSysvolSection.gpoCount = $gpoList.Count
        $gpoSysvolSection.gpos = @($gpoList)
        $gpoSysvolSection.hardenedUncPaths = @($hardenedUncList)
        $gpoSysvolSection.gppCpasswordDetectedCount = $cpasswordGpos.Count
        $gpoSysvolSection.gppCpasswordAffectedGpos = @($cpasswordGpos)
        $gpoSysvolSection.status = 'ok'
    } catch {
        Add-CollectionError -Section 'gpoSysvol' -Item 'GroupPolicyContainers' -Code 'GPO_QUERY_ERROR' -Message $_.Exception.Message
    }
}

# ==============================================================================
# MODULE 8: ad_trust_sid_filtering (modules.trusts)
# ==============================================================================
$trustsSection = [ordered]@{
    status                 = 'uncollected'
    querySucceeded         = $false
    trustCount             = 0
    trusts                 = @()
    sidHistoryAccountCount = $null
    truncated              = $false
}

if ($adModuleAvailable -and -not (Test-RuntimeExceeded)) {
    try {
        $rawTrusts = @(Get-ADTrust -Filter * -Properties TrustType, Direction, IntraForest, SelectiveAuthentication, SIDFilteringQuarantined, ForestTransitive, UsesRC4Encryption, UsesAESKeys, trustAttributes -ErrorAction Stop)
        if ($rawTrusts.Count -gt $MaxRecordsPerCategory) {
            $trustsSection.truncated = $true
            $null = $truncatedSections.Add('trusts.trusts')
            $rawTrusts = @($rawTrusts | Select-Object -First $MaxRecordsPerCategory)
        }
        $trustList = New-Object System.Collections.ArrayList
        foreach ($tr in $rawTrusts) {
            $mask = if ($null -ne $tr.trustAttributes) { [int]$tr.trustAttributes } else { $null }
            $null = $trustList.Add([ordered]@{
                targetName               = [string]$tr.Name
                trustType                = [string]$tr.TrustType
                trustDirection           = [string]$tr.Direction
                isIntraForest            = [bool]$tr.IntraForest
                trustAttributesBitmask   = $mask
                sidFilteringQuarantined  = if ($null -ne $mask) { (($mask -band 0x4) -ne 0) } else { [bool]$tr.SIDFilteringQuarantined }
                treatAsExternal          = if ($null -ne $mask) { (($mask -band 0x40) -ne 0) } else { $null }
                selectiveAuthentication  = if ($null -ne $mask) { (($mask -band 0x10) -ne 0) } else { [bool]$tr.SelectiveAuthentication }
                tgtDelegationEnabled     = if ($null -ne $mask) { (($mask -band 0x800) -ne 0) } else { $null }
                usesRc4Encryption        = [bool]$tr.UsesRC4Encryption
                usesAesEncryption        = [bool]$tr.UsesAESKeys
            })
        }

        $sidHistoryObjs = @(Get-ADObject -LDAPFilter '(sIDHistory=*)' -ResultSetSize ($MaxRecordsPerCategory + 1) -ErrorAction SilentlyContinue)
        if ($sidHistoryObjs.Count -gt $MaxRecordsPerCategory) {
            $trustsSection.truncated = $true
            $null = $truncatedSections.Add('trusts.sidHistoryAccountCount')
        }

        $trustsSection.querySucceeded = $true
        $trustsSection.trustCount = $trustList.Count
        $trustsSection.trusts = @($trustList)
        $trustsSection.sidHistoryAccountCount = [Math]::Min($sidHistoryObjs.Count, $MaxRecordsPerCategory)
        $trustsSection.status = 'ok'
    } catch {
        Add-CollectionError -Section 'trusts' -Item 'Get-ADTrust' -Code 'AD_TRUST_QUERY_ERROR' -Message $_.Exception.Message
    }
}

# ==============================================================================
# MODULE 9: ad_stale_accounts_krbtgt (modules.staleAccountsKrbtgt)
# ==============================================================================
$staleAccountsSection = [ordered]@{
    status                                 = 'uncollected'
    querySucceeded                         = $false
    krbtgt                                 = $null
    totalEnabledUsers                      = $null
    staleEnabledUsersCount                 = $null
    missingLastLogonTimestampUsersCount    = $null
    passwordNeverExpiresUsersCount         = $null
    stalePrivilegedAccountsCount           = $null
    privilegedPasswordNeverExpiresCount    = $null
    stalePrivilegedSamples                 = @()
    totalEnabledComputers                  = $null
    staleEnabledComputersCount             = $null
    missingLastLogonTimestampComputersCount = $null
    nonGmsaServiceAccountsCount            = $null
    nonGmsaPasswordNeverExpiresCount       = $null
    gmsaAccountCount                       = $kerberosExposureSection.gmsaAccountCount
    collectorStaleThresholdDays            = $StaleAccountDays
    replicationLagNotice                   = "lastLogonTimestamp has up to a 14-day AD replication lag by design; single-DC snapshots do not aggregate per-DC non-replicated lastLogon."
    truncated                              = $false
}

if ($adModuleAvailable -and -not (Test-RuntimeExceeded)) {
    try {
        $nowUtc = (Get-Date).ToUniversalTime()
        $staleCutoff = $nowUtc.AddDays(-$StaleAccountDays)

        # Read-only KRBTGT timestamp metadata (NEVER extracts keys/hashes)
        $krbtgtObj = Get-ADUser -Identity 'krbtgt' -Properties Enabled, PasswordLastSet, 'msDS-SupportedEncryptionTypes' -ErrorAction Stop
        $krbAge = if ($null -ne $krbtgtObj.PasswordLastSet) {
            [Math]::Max(0, [Math]::Round(($nowUtc - $krbtgtObj.PasswordLastSet.ToUniversalTime()).TotalDays, 1))
        } else { $null }
        $staleAccountsSection.krbtgt = [ordered]@{
            found                    = $true
            samAccountName           = [string]$krbtgtObj.SamAccountName
            enabled                  = [bool]$krbtgtObj.Enabled
            passwordLastSet          = if ($null -ne $krbtgtObj.PasswordLastSet) { $krbtgtObj.PasswordLastSet.ToUniversalTime().ToString('o') } else { $null }
            passwordAgeDays          = $krbAge
            supportedEncryptionTypes = if ($null -ne $krbtgtObj.'msDS-SupportedEncryptionTypes') { [int]$krbtgtObj.'msDS-SupportedEncryptionTypes' } else { $null }
        }

        $enabledUsers = @(Get-ADUser -Filter 'Enabled -eq $true' -Properties lastLogonTimestamp, PasswordLastSet, PasswordNeverExpires, adminCount, ServicePrincipalName -ResultSetSize ($MaxRecordsPerCategory * 4) -ErrorAction Stop)
        if ($enabledUsers.Count -ge ($MaxRecordsPerCategory * 4)) {
            $staleAccountsSection.truncated = $true
            $null = $truncatedSections.Add('staleAccountsKrbtgt.users')
        }

        $staleUsers = 0
        $missingTsUsers = 0
        $pneUsers = 0
        $stalePriv = 0
        $pnePriv = 0
        $nonGmsaSvc = 0
        $nonGmsaPne = 0
        $privSamples = New-Object System.Collections.ArrayList

        foreach ($u in $enabledUsers) {
            if ([string]$u.SamAccountName -ieq 'krbtgt') { continue }
            $pne = [bool]$u.PasswordNeverExpires
            $isPriv = ($u.adminCount -eq 1)
            $isSvc = (@($u.ServicePrincipalName).Count -gt 0 -or [string]$u.SamAccountName -match '^(svc|service|app|sql|backup)[-_]')
            if ($pne) { $pneUsers++ }
            if ($isPriv -and $pne) { $pnePriv++ }
            if ($isSvc) {
                $nonGmsaSvc++
                if ($pne) { $nonGmsaPne++ }
            }

            $llAge = $null
            $isStale = $false
            if ($null -eq $u.lastLogonTimestamp) {
                $missingTsUsers++
            } else {
                $llDate = [DateTime]::FromFileTimeUtc([long]$u.lastLogonTimestamp)
                $llAge = [Math]::Max(0, [Math]::Round(($nowUtc - $llDate).TotalDays, 1))
                if ($llDate -lt $staleCutoff) {
                    $staleUsers++
                    $isStale = $true
                }
            }
            if ($isPriv -and $isStale) { $stalePriv++ }
            if ($isPriv -and ($isStale -or $pne) -and $privSamples.Count -lt 25) {
                $pwdAge = if ($null -ne $u.PasswordLastSet) { [Math]::Max(0, [Math]::Round(($nowUtc - $u.PasswordLastSet.ToUniversalTime()).TotalDays, 1)) } else { $null }
                $null = $privSamples.Add([ordered]@{
                    samAccountName            = [string]$u.SamAccountName
                    enabled                   = $true
                    isPrivileged              = $true
                    passwordNeverExpires      = $pne
                    lastLogonTimestampAgeDays = $llAge
                    passwordAgeDays           = $pwdAge
                })
            }
        }

        $enabledComps = @(Get-ADComputer -Filter 'Enabled -eq $true' -Properties lastLogonTimestamp -ResultSetSize ($MaxRecordsPerCategory * 4) -ErrorAction Stop)
        $staleComps = 0
        $missingTsComps = 0
        foreach ($c in $enabledComps) {
            if ($null -eq $c.lastLogonTimestamp) {
                $missingTsComps++
            } else {
                $llDate = [DateTime]::FromFileTimeUtc([long]$c.lastLogonTimestamp)
                if ($llDate -lt $staleCutoff) { $staleComps++ }
            }
        }

        $staleAccountsSection.querySucceeded = $true
        $staleAccountsSection.totalEnabledUsers = $enabledUsers.Count
        $staleAccountsSection.staleEnabledUsersCount = $staleUsers
        $staleAccountsSection.missingLastLogonTimestampUsersCount = $missingTsUsers
        $staleAccountsSection.passwordNeverExpiresUsersCount = $pneUsers
        $staleAccountsSection.stalePrivilegedAccountsCount = $stalePriv
        $staleAccountsSection.privilegedPasswordNeverExpiresCount = $pnePriv
        $staleAccountsSection.stalePrivilegedSamples = @($privSamples)
        $staleAccountsSection.totalEnabledComputers = $enabledComps.Count
        $staleAccountsSection.staleEnabledComputersCount = $staleComps
        $staleAccountsSection.missingLastLogonTimestampComputersCount = $missingTsComps
        $staleAccountsSection.nonGmsaServiceAccountsCount = $nonGmsaSvc
        $staleAccountsSection.nonGmsaPasswordNeverExpiresCount = $nonGmsaPne
        $staleAccountsSection.status = 'ok'
    } catch {
        Add-CollectionError -Section 'staleAccountsKrbtgt' -Item 'LifecycleQueries' -Code 'AD_LIFECYCLE_QUERY_ERROR' -Message $_.Exception.Message
    }
}

$stopwatch.Stop()

$bundle = [ordered]@{
    schemaId      = $SCHEMA_ID
    schemaVersion = $SCHEMA_VERSION
    collector     = [ordered]@{
        name       = $COLLECTOR_NAME
        version    = $COLLECTOR_VERSION
        readOnly   = $true
        durationMs = [int]$stopwatch.ElapsedMilliseconds
    }
    collectedAt   = (Get-Date).ToUniversalTime().ToString('o')
    scope         = [ordered]@{
        coverageLevel                  = if ($isDomainController) { 'single_domain_controller' } else { 'domain_member_query' }
        collectionScopeType            = if ($isDomainController) { 'single_dc' } else { 'partial_domain' }
        singleDcSnapshot               = $true
        forestWideClaimSupported       = $false
        queriedDomainController        = $queriedDc
        queriedDomainDns               = $domainMeta.dnsRoot
        forestRootDns                  = $forestRootDns
        totalDomainControllersInDomain = $domainMeta.totalDomainControllers
        unsupportedAreas               = @($unsupportedAreas)
        limitsApplied                  = [ordered]@{
            maxRecordsPerCategory = $MaxRecordsPerCategory
            maxOutputBytes        = $MaxOutputBytes
            maxRuntimeSeconds     = $MaxRuntimeSeconds
        }
        truncatedSections              = @($truncatedSections)
    }
    executionContext = [ordered]@{
        isElevatedAdmin             = $isElevated
        adPowerShellModuleAvailable = $adModuleAvailable
        groupPolicyModuleAvailable  = $gpModuleAvailable
        executedOnDomainController  = $isDomainController
        accountContextType          = if ($isElevated -and $isDomainController) { 'domain_admin' } elseif ($isElevated) { 'local_admin' } else { 'domain_user' }
        unavailableDependencies     = @($unavailableDeps)
    }
    domain           = $domainMeta
    domainController = $dcMeta
    collectionErrors = @($collectionErrors)
    modules          = [ordered]@{
        passwordPolicy      = $passwordPolicySection
        privilegedGroups    = $privilegedGroupsSection
        kerberosDelegation  = $kerberosDelegationSection
        kerberosExposure    = $kerberosExposureSection
        ldapHardening       = $ldapHardeningSection
        adcsTemplates       = $adcsTemplatesSection
        gpoSysvol           = $gpoSysvolSection
        trusts              = $trustsSection
        staleAccountsKrbtgt = $staleAccountsSection
    }
}

$json = $bundle | ConvertTo-Json -Depth 10 -Compress:$false
$bytes = [System.Text.Encoding]::UTF8.GetByteCount($json)
if ($bytes -gt $MaxOutputBytes) {
    $json = $bundle | ConvertTo-Json -Depth 10 -Compress
    $bytes = [System.Text.Encoding]::UTF8.GetByteCount($json)
}

if ($bytes -gt 524288) {
    Write-Warning "Serialized bundle ($bytes bytes) exceeds 512 KB SoVaEye limit. Re-run with a smaller -MaxRecordsPerCategory."
}

[System.IO.File]::WriteAllText($OutputPath, $json, [System.Text.UTF8Encoding]::new($false))
Write-Output "SoVaEye AD offline evidence bundle written to $OutputPath ($bytes bytes, readOnly=true, schema=$SCHEMA_ID@$SCHEMA_VERSION)"
