<#
.SYNOPSIS
    SoVaEye Read-Only Windows Offline Security Evidence Collector (Stage 8D.1 + 8D.2 + 8D.3).

.DESCRIPTION
    Collects bounded, sanitized, strictly read-only configuration evidence for all twelve
    Windows Security assessment modules into a versioned JSON bundle
    (schemaId: "sovaeye.windows.offline_bundle", schemaVersion: "1.2.0",
    backward-compatible with v1.0.0 and v1.1.0 consumers).

    Covered modules:
      1.  win_patch_update_compliance             (modules.patch)
      2.  win_account_lockout_password_policy     (modules.accounts)
      3.  win_defender_endpoint_posture           (modules.defender)
      4.  win_firewall_profile_posture            (modules.firewall)
      5.  win_bitlocker_volume_encryption         (modules.bitlocker)
      6.  win_smb_protocol_signing                (modules.smb)
      7.  win_audit_logging_policy                (modules.audit)
      8.  win_powershell_logging_constrained_mode (modules.powershell)
      9.  win_lsa_credential_guard                (modules.lsa)
      10. win_service_permissions_unquoted_paths  (modules.services)
      11. win_winrm_remoting_hardening            (modules.winrm)
      12. win_rdp_network_level_auth              (modules.rdp)

    STRICT SECURITY GUARANTEES:
      - Strictly read-only: NEVER modifies registry values, policies, services,
        accounts, firewall rules, Defender settings, BitLocker, SMB, WinRM, RDP, or ACLs.
      - NEVER collects passwords, NTLM/LM hashes, SAM/SECURITY/SYSTEM hives, LSASS
        memory or process handles, Kerberos tickets, DPAPI blobs, Credential Manager
        entries, PowerShell command history, script contents, transcripts, private
        keys, certificate private-key material, or BitLocker 48-digit recovery passwords.
      - NEVER opens network connections (no WinRM/RDP/HTTP connections), installs
        software, downloads remote scripts, or executes dynamic code from external inputs.
      - Refuses reparse points / symlinks when reading local evidence files or
        inspecting service paths/directories.
      - Enforces bounded collection counts, string truncation, per-section error
        capture, and a strict maximum output size (<= 490 KB safe ceiling for
        SoVaEye's 512 KB ingestion cap).

.PARAMETER OutputPath
    Destination path for the generated UTF-8 JSON evidence bundle.

.PARAMETER MaxRuntimeSeconds
    Soft execution budget in seconds (default: 45, bounded 10..120).

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\sovaeye-windows-collector.ps1 -OutputPath C:\Temp\win-host-bundle.json

.NOTES
    Collector Version : 1.2.0
    Schema Version    : 1.2.0
    Recommended Rights: Local Administrator (read-only) for complete BitLocker,
                        Defender preferences/exclusions, Local Security Policy,
                        auditpol subcategories, WS-Man listener config, optional
                        feature states, and SCM ACLs.
                        Non-admin runs record explicit collection errors instead of
                        silently treating missing evidence as secure.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$OutputPath,

    [Parameter(Mandatory = $false)]
    [ValidateRange(10, 120)]
    [int]$MaxRuntimeSeconds = 45
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$COLLECTOR_NAME        = 'sovaeye-windows-collector.ps1'
$COLLECTOR_VERSION     = '1.2.0'
$SCHEMA_ID             = 'sovaeye.windows.offline_bundle'
$SCHEMA_VERSION        = '1.2.0'
$MAX_BUNDLE_BYTES      = 490000
$MAX_HOTFIXES          = 60
$MAX_LOCAL_USERS       = 100
$MAX_GROUP_MEMBERS     = 60
$MAX_FW_RULES          = 80
$MAX_EXCLUSIONS        = 80
$MAX_ASR_RULES         = 40
$MAX_VOLUMES           = 24
$MAX_AUDIT_SUBCATS     = 120
$MAX_SERVICES          = 120
$MAX_STRING_LEN        = 512

$stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
$collectionErrors = New-Object System.Collections.Generic.List[object]

function Add-CollectionError {
    param(
        [string]$Section,
        [string]$Item,
        [string]$Code,
        [string]$Message
    )
    $cleanMsg = Sanitize-String -Value $Message -MaxLen 300
    $collectionErrors.Add([ordered]@{
        section = $Section
        item    = $Item
        code    = $Code
        message = $cleanMsg
    }) | Out-Null
}

function Test-BudgetExceeded {
    return ($stopwatch.Elapsed.TotalSeconds -ge $MaxRuntimeSeconds)
}

function Sanitize-String {
    param(
        [AllowNull()]
        [object]$Value,
        [int]$MaxLen = $MAX_STRING_LEN
    )
    if ($null -eq $Value) { return $null }
    $s = [string]$Value
    # Strip any accidental BitLocker 48-digit recovery password
    $s = [regex]::Replace($s, '\b\d{6}(?:-\d{6}){7}\b', '[REDACTED_BITLOCKER_RECOVERY_KEY]')
    # Strip any accidental NTLM LM:NT hash pair
    $s = [regex]::Replace($s, '\b[0-9a-fA-F]{32}:[0-9a-fA-F]{32}\b', '[REDACTED_NTLM_HASH]')
    # Strip any PEM private key block or header
    $s = [regex]::Replace($s, '-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----', '[REDACTED_PRIVATE_KEY]')
    $s = [regex]::Replace($s, '-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----', '[REDACTED_PRIVATE_KEY]')
    # Strip inline URL credentials (scheme://user:pass@host)
    $s = [regex]::Replace($s, '(\b(?:https?|ftp|sftp)://)([^/\s:@]+):([^/\s@]+)@', '$1[REDACTED]:[REDACTED]@', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    # Strip Bearer / Basic headers
    $s = [regex]::Replace($s, '(Bearer\s+)[A-Za-z0-9\-._~+/]+=*', '$1[REDACTED]', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    $s = [regex]::Replace($s, '(Basic\s+)[A-Za-z0-9+/=]{8,}', '$1[REDACTED]', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if ($s.Length -gt $MaxLen) {
        return $s.Substring(0, $MaxLen)
    }
    return $s
}

function Test-SafeRegularFile {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            return $false
        }
        return $true
    } catch {
        return $false
    }
}

function Get-RegistryValueSafe {
    param(
        [string]$Path,
        [string]$Name
    )
    try {
        if (-not (Test-Path -LiteralPath $Path)) { return $null }
        $props = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
        return $props.$Name
    } catch {
        return $null
    }
}

function Test-IsAdministrator {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Get-ServiceStateSafe {
    param([string]$Name)
    try {
        $svc = Get-Service -Name $Name -ErrorAction Stop
        $cimSvc = $null
        try {
            $cimSvc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue
        } catch {}
        return [ordered]@{
            name      = $Name
            present   = $true
            status    = [string]$svc.Status
            startMode = if ($null -ne $cimSvc) { [string]$cimSvc.StartMode } else { 'Unknown' }
        }
    } catch {
        return [ordered]@{
            name      = $Name
            present   = $false
            status    = 'NotFound'
            startMode = 'Unknown'
        }
    }
}

# ---------------------------------------------------------------------------
# 1. Host & OS Identity
# ---------------------------------------------------------------------------
$isAdmin = Test-IsAdministrator
$hostInfo = [ordered]@{
    hostnameIdentifier = Sanitize-String -Value $env:COMPUTERNAME -MaxLen 128
    caption            = 'Unknown Windows'
    editionId          = 'Unknown'
    productType        = 'Unknown'
    displayVersion     = ''
    releaseId          = ''
    version            = ''
    buildNumber        = 0
    ubr                = $null
    architecture       = Sanitize-String -Value $env:PROCESSOR_ARCHITECTURE -MaxLen 32
    domainRole         = 'Unknown'
    partOfDomain       = $false
    isElevatedAdmin    = $isAdmin
}

try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    $cvPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'

    $hostInfo.caption = Sanitize-String -Value $os.Caption -MaxLen 160
    $hostInfo.version = Sanitize-String -Value $os.Version -MaxLen 64
    $parsedBuild = 0
    if ([int]::TryParse([string]$os.BuildNumber, [ref]$parsedBuild)) {
        $hostInfo.buildNumber = $parsedBuild
    }
    $ubrVal = Get-RegistryValueSafe -Path $cvPath -Name 'UBR'
    if ($null -ne $ubrVal) { $hostInfo.ubr = [int]$ubrVal }

    $edVal = Get-RegistryValueSafe -Path $cvPath -Name 'EditionID'
    if ($null -ne $edVal) { $hostInfo.editionId = Sanitize-String -Value $edVal -MaxLen 64 }

    $dvVal = Get-RegistryValueSafe -Path $cvPath -Name 'DisplayVersion'
    if ($null -ne $dvVal) { $hostInfo.displayVersion = Sanitize-String -Value $dvVal -MaxLen 32 }

    $riVal = Get-RegistryValueSafe -Path $cvPath -Name 'ReleaseId'
    if ($null -ne $riVal) { $hostInfo.releaseId = Sanitize-String -Value $riVal -MaxLen 32 }

    $hostInfo.architecture = Sanitize-String -Value $os.OSArchitecture -MaxLen 32
    $hostInfo.productType = switch ([int]$os.ProductType) {
        1 { 'Workstation' }
        2 { 'DomainController' }
        3 { 'Server' }
        default { 'Unknown' }
    }
    $hostInfo.partOfDomain = [bool]$cs.PartOfDomain
    $hostInfo.domainRole = switch ([int]$cs.DomainRole) {
        0 { 'StandaloneWorkstation' }
        1 { 'MemberWorkstation' }
        2 { 'StandaloneServer' }
        3 { 'MemberServer' }
        4 { 'BackupDomainController' }
        5 { 'PrimaryDomainController' }
        default { 'Unknown' }
    }
} catch {
    Add-CollectionError -Section 'host' -Item 'Win32_OperatingSystem' -Code 'CIM_QUERY_FAILED' -Message $_.Exception.Message
}

# ---------------------------------------------------------------------------
# 2. Module Section: Patch & Servicing Baseline (win_patch_update_compliance)
# ---------------------------------------------------------------------------
$patchSection = [ordered]@{
    status                 = 'ok'
    hotfixQuerySucceeded   = $false
    hotfixesTruncated      = $false
    hotfixes               = @()
    pendingReboot          = [ordered]@{
        cbsRebootPending          = $false
        windowsUpdateRebootReq    = $false
        pendingFileRenameOpsCount = 0
        anyPending                = $false
    }
    windowsUpdateService   = Get-ServiceStateSafe -Name 'wuauserv'
    windowsUpdatePolicy    = [ordered]@{
        noAutoUpdate      = $null
        auOptions         = $null
        useWUServer       = $null
        wsusServerPresent = $false
        wsusUsesHttps     = $null
    }
}

if (-not (Test-BudgetExceeded)) {
    try {
        $rawHotfixes = @(Get-CimInstance -ClassName Win32_QuickFixEngineering -ErrorAction Stop |
            Select-Object HotFixID, Description, InstalledOn)
        $patchSection.hotfixQuerySucceeded = $true
        if ($rawHotfixes.Count -gt $MAX_HOTFIXES) {
            $patchSection.hotfixesTruncated = $true
        }
        $list = New-Object System.Collections.Generic.List[object]
        foreach ($hf in ($rawHotfixes | Select-Object -First $MAX_HOTFIXES)) {
            $isoDate = $null
            if ($null -ne $hf.InstalledOn) {
                try {
                    $dt = [datetime]$hf.InstalledOn
                    $isoDate = $dt.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                } catch {
                    $isoDate = Sanitize-String -Value $hf.InstalledOn -MaxLen 32
                }
            }
            $list.Add([ordered]@{
                hotFixId    = Sanitize-String -Value $hf.HotFixID -MaxLen 32
                description = Sanitize-String -Value $hf.Description -MaxLen 64
                installedOn = $isoDate
            }) | Out-Null
        }
        $patchSection.hotfixes = @($list)
    } catch {
        $patchSection.status = 'partial'
        Add-CollectionError -Section 'patch' -Item 'Win32_QuickFixEngineering' -Code 'HOTFIX_QUERY_FAILED' -Message $_.Exception.Message
    }

    try {
        $cbsPending = Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
        $wuPending = Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
        $pfro = Get-RegistryValueSafe -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name 'PendingFileRenameOperations'
        $pfroCount = if ($null -ne $pfro) { @($pfro).Count } else { 0 }

        $patchSection.pendingReboot.cbsRebootPending = [bool]$cbsPending
        $patchSection.pendingReboot.windowsUpdateRebootReq = [bool]$wuPending
        $patchSection.pendingReboot.pendingFileRenameOpsCount = [int]$pfroCount
        $patchSection.pendingReboot.anyPending = [bool]($cbsPending -or $wuPending)
    } catch {
        Add-CollectionError -Section 'patch' -Item 'pendingReboot' -Code 'REGISTRY_READ_FAILED' -Message $_.Exception.Message
    }

    try {
        $auPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
        $wuPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
        $noAu = Get-RegistryValueSafe -Path $auPath -Name 'NoAutoUpdate'
        $auOpt = Get-RegistryValueSafe -Path $auPath -Name 'AUOptions'
        $useWsus = Get-RegistryValueSafe -Path $auPath -Name 'UseWUServer'
        $wuServer = Get-RegistryValueSafe -Path $wuPath -Name 'WUServer'

        if ($null -ne $noAu) { $patchSection.windowsUpdatePolicy.noAutoUpdate = ([int]$noAu -eq 1) }
        if ($null -ne $auOpt) { $patchSection.windowsUpdatePolicy.auOptions = [int]$auOpt }
        if ($null -ne $useWsus) { $patchSection.windowsUpdatePolicy.useWUServer = ([int]$useWsus -eq 1) }
        if ($null -ne $wuServer -and [string]::IsNullOrWhiteSpace([string]$wuServer) -eq $false) {
            $patchSection.windowsUpdatePolicy.wsusServerPresent = $true
            $patchSection.windowsUpdatePolicy.wsusUsesHttps = ([string]$wuServer).Trim().StartsWith('https://', [System.StringComparison]::OrdinalIgnoreCase)
        }
    } catch {
        Add-CollectionError -Section 'patch' -Item 'windowsUpdatePolicy' -Code 'REGISTRY_READ_FAILED' -Message $_.Exception.Message
    }
}

# ---------------------------------------------------------------------------
# 3. Module Section: Account Lockout & Local Password Policy
#    (win_account_lockout_password_policy) — NEVER collects hashes or secrets
# ---------------------------------------------------------------------------
$accountsSection = [ordered]@{
    status                 = 'ok'
    policySource           = if ($hostInfo.partOfDomain) { 'domain_or_local_effective' } else { 'local_policy' }
    accountPolicyCollected = $false
    accountPolicy          = [ordered]@{
        minimumPasswordLength   = $null
        passwordHistorySize     = $null
        maxPasswordAgeDays      = $null
        minPasswordAgeDays      = $null
        passwordComplexity      = $null
        clearTextPassword       = $null
        lockoutThreshold        = $null
        lockoutDurationMinutes  = $null
        lockoutWindowMinutes    = $null
    }
    localUsersCollected    = $false
    localUsersTruncated    = $false
    localUsers             = @()
    privilegedGroups       = @()
}

if (-not (Test-BudgetExceeded)) {
    # Export effective local security policy strictly to an isolated temp file via secedit /export (read-only)
    $secpolParsed = $false
    if ($isAdmin) {
        $tmpSecpol = Join-Path ([System.IO.Path]::GetTempPath()) ("sovaeye-secpol-" + [guid]::NewGuid().ToString('N') + ".inf")
        try {
            $proc = Start-Process -FilePath 'secedit.exe' -ArgumentList @('/export', '/areas', 'SECURITYPOLICY', '/cfg', $tmpSecpol, '/quiet') -NoNewWindow -PassThru -ErrorAction Stop
            if ($proc.WaitForExit(10000) -and $proc.ExitCode -eq 0 -and (Test-SafeRegularFile -Path $tmpSecpol)) {
                $lines = Get-Content -LiteralPath $tmpSecpol -TotalCount 400 -ErrorAction Stop
                foreach ($line in $lines) {
                    if ($line -match '^\s*MinimumPasswordLength\s*=\s*(\d+)') { $accountsSection.accountPolicy.minimumPasswordLength = [int]$Matches[1] }
                    elseif ($line -match '^\s*PasswordHistorySize\s*=\s*(\d+)') { $accountsSection.accountPolicy.passwordHistorySize = [int]$Matches[1] }
                    elseif ($line -match '^\s*MaximumPasswordAge\s*=\s*(-?\d+)') { $accountsSection.accountPolicy.maxPasswordAgeDays = [int]$Matches[1] }
                    elseif ($line -match '^\s*MinimumPasswordAge\s*=\s*(\d+)') { $accountsSection.accountPolicy.minPasswordAgeDays = [int]$Matches[1] }
                    elseif ($line -match '^\s*PasswordComplexity\s*=\s*(\d+)') { $accountsSection.accountPolicy.passwordComplexity = ([int]$Matches[1] -eq 1) }
                    elseif ($line -match '^\s*ClearTextPassword\s*=\s*(\d+)') { $accountsSection.accountPolicy.clearTextPassword = ([int]$Matches[1] -eq 1) }
                    elseif ($line -match '^\s*LockoutBadCount\s*=\s*(\d+)') { $accountsSection.accountPolicy.lockoutThreshold = [int]$Matches[1] }
                    elseif ($line -match '^\s*LockoutDuration\s*=\s*(-?\d+)') { $accountsSection.accountPolicy.lockoutDurationMinutes = [int]$Matches[1] }
                    elseif ($line -match '^\s*ResetLockoutCount\s*=\s*(\d+)') { $accountsSection.accountPolicy.lockoutWindowMinutes = [int]$Matches[1] }
                }
                $accountsSection.accountPolicyCollected = $true
                $secpolParsed = $true
            } else {
                Add-CollectionError -Section 'accounts' -Item 'secedit' -Code 'SECEDIT_EXPORT_FAILED' -Message 'secedit /export did not complete cleanly within timeout.'
            }
        } catch {
            Add-CollectionError -Section 'accounts' -Item 'secedit' -Code 'SECEDIT_ERROR' -Message $_.Exception.Message
        } finally {
            if (Test-Path -LiteralPath $tmpSecpol) {
                Remove-Item -LiteralPath $tmpSecpol -Force -ErrorAction SilentlyContinue
            }
        }
    } else {
        Add-CollectionError -Section 'accounts' -Item 'secedit' -Code 'PRIVILEGE_REQUIRED' -Message 'Administrator privileges required to read full Local Security Policy (PasswordComplexity / ClearTextPassword).'
    }

    # Fallback read-only `net accounts` for basic numeric policy if secedit unavailable
    if (-not $secpolParsed) {
        try {
            $netOut = & net.exe accounts 2>&1
            if ($LASTEXITCODE -eq 0) {
                foreach ($line in $netOut) {
                    if ($line -match 'Minimum password length:\s*(\d+)') { $accountsSection.accountPolicy.minimumPasswordLength = [int]$Matches[1] }
                    elseif ($line -match 'Length of password history maintained:\s*(\d+|None)') {
                        $accountsSection.accountPolicy.passwordHistorySize = if ($Matches[1] -eq 'None') { 0 } else { [int]$Matches[1] }
                    }
                    elseif ($line -match 'Maximum password age \(days\):\s*(\d+|Unlimited)') {
                        $accountsSection.accountPolicy.maxPasswordAgeDays = if ($Matches[1] -eq 'Unlimited') { -1 } else { [int]$Matches[1] }
                    }
                    elseif ($line -match 'Minimum password age \(days\):\s*(\d+)') { $accountsSection.accountPolicy.minPasswordAgeDays = [int]$Matches[1] }
                    elseif ($line -match 'Lockout threshold:\s*(\d+|Never)') {
                        $accountsSection.accountPolicy.lockoutThreshold = if ($Matches[1] -eq 'Never') { 0 } else { [int]$Matches[1] }
                    }
                    elseif ($line -match 'Lockout duration \(minutes\):\s*(\d+)') { $accountsSection.accountPolicy.lockoutDurationMinutes = [int]$Matches[1] }
                    elseif ($line -match 'Lockout observation window \(minutes\):\s*(\d+)') { $accountsSection.accountPolicy.lockoutWindowMinutes = [int]$Matches[1] }
                }
                $accountsSection.accountPolicyCollected = $true
            }
        } catch {
            Add-CollectionError -Section 'accounts' -Item 'net_accounts' -Code 'NET_ACCOUNTS_FAILED' -Message $_.Exception.Message
        }
    }

    # Local accounts metadata ONLY (never password hashes)
    try {
        if (Get-Command -Name 'Get-LocalUser' -ErrorAction SilentlyContinue) {
            $rawUsers = @(Get-LocalUser -ErrorAction Stop)
            $accountsSection.localUsersCollected = $true
            if ($rawUsers.Count -gt $MAX_LOCAL_USERS) { $accountsSection.localUsersTruncated = $true }
            $userList = New-Object System.Collections.Generic.List[object]
            foreach ($u in ($rawUsers | Select-Object -First $MAX_LOCAL_USERS)) {
                $sidStr = [string]$u.SID.Value
                $rid = $null
                if ($sidStr -match '-(\d+)$') { $rid = [int]$Matches[1] }
                $userList.Add([ordered]@{
                    name                 = Sanitize-String -Value $u.Name -MaxLen 64
                    rid                  = $rid
                    enabled              = [bool]$u.Enabled
                    passwordRequired     = [bool]$u.PasswordRequired
                    passwordNeverExpires = [bool]($null -eq $u.PasswordExpires)
                    userMayChangePassword = [bool]$u.UserMayChangePassword
                    lastLogon            = if ($null -ne $u.LastLogon) { $u.LastLogon.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { $null }
                    passwordLastSet      = if ($null -ne $u.PasswordLastSet) { $u.PasswordLastSet.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { $null }
                }) | Out-Null
            }
            $accountsSection.localUsers = @($userList)
        } else {
            Add-CollectionError -Section 'accounts' -Item 'Get-LocalUser' -Code 'CMDLET_UNAVAILABLE' -Message 'Microsoft.PowerShell.LocalAccounts module is unavailable on this host.'
        }
    } catch {
        $accountsSection.status = 'partial'
        Add-CollectionError -Section 'accounts' -Item 'Get-LocalUser' -Code 'LOCAL_USERS_QUERY_FAILED' -Message $_.Exception.Message
    }

    # Security-sensitive local groups membership metadata
    $sensitiveGroups = @('Administrators', 'Remote Desktop Users', 'Backup Operators', 'Remote Management Users')
    $groupList = New-Object System.Collections.Generic.List[object]
    foreach ($grp in $sensitiveGroups) {
        try {
            if (Get-Command -Name 'Get-LocalGroupMember' -ErrorAction SilentlyContinue) {
                $members = @(Get-LocalGroupMember -Group $grp -ErrorAction Stop)
                $memberNames = New-Object System.Collections.Generic.List[string]
                foreach ($m in ($members | Select-Object -First $MAX_GROUP_MEMBERS)) {
                    $memberNames.Add((Sanitize-String -Value ("$($m.ObjectClass):$($m.PrincipalSource):$($m.Name)") -MaxLen 128)) | Out-Null
                }
                $groupList.Add([ordered]@{
                    groupName   = $grp
                    collected   = $true
                    memberCount = $members.Count
                    truncated   = ($members.Count -gt $MAX_GROUP_MEMBERS)
                    members     = @($memberNames)
                }) | Out-Null
            }
        } catch {
            # Group may not exist on all SKUs (e.g. Domain Controllers); record explicitly
            $groupList.Add([ordered]@{
                groupName   = $grp
                collected   = $false
                memberCount = $null
                truncated   = $false
                members     = @()
            }) | Out-Null
            Add-CollectionError -Section 'accounts' -Item "LocalGroup:$grp" -Code 'GROUP_MEMBER_QUERY_FAILED' -Message $_.Exception.Message
        }
    }
    $accountsSection.privilegedGroups = @($groupList)
}

# ---------------------------------------------------------------------------
# 4. Module Section: Microsoft Defender & Exploit Protection
#    (win_defender_endpoint_posture)
# ---------------------------------------------------------------------------
$defenderSection = [ordered]@{
    status                      = 'ok'
    service                     = Get-ServiceStateSafe -Name 'WinDefend'
    cmdletAvailable             = $false
    computerStatus              = $null
    preferences                 = $null
    thirdPartyAvProducts        = @()
    thirdPartyAvQuerySupported  = $false
}

if (-not (Test-BudgetExceeded)) {
    # Check WSC SecurityCenter2 on Workstation editions only (not present on Server SKUs)
    if ($hostInfo.productType -eq 'Workstation') {
        try {
            $avProducts = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName 'AntiVirusProduct' -ErrorAction Stop)
            $defenderSection.thirdPartyAvQuerySupported = $true
            $avList = New-Object System.Collections.Generic.List[object]
            foreach ($p in ($avProducts | Select-Object -First 10)) {
                $avList.Add([ordered]@{
                    displayName  = Sanitize-String -Value $p.displayName -MaxLen 128
                    productState = [int]$p.productState
                }) | Out-Null
            }
            $defenderSection.thirdPartyAvProducts = @($avList)
        } catch {
            Add-CollectionError -Section 'defender' -Item 'SecurityCenter2' -Code 'WSC_QUERY_FAILED' -Message $_.Exception.Message
        }
    }

    if (Get-Command -Name 'Get-MpComputerStatus' -ErrorAction SilentlyContinue) {
        $defenderSection.cmdletAvailable = $true
        try {
            $st = Get-MpComputerStatus -ErrorAction Stop
            $sigLastUpdated = $null
            if ($null -ne $st.AntivirusSignatureLastUpdated) {
                $sigLastUpdated = ([datetime]$st.AntivirusSignatureLastUpdated).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            }
            $defenderSection.computerStatus = [ordered]@{
                amServiceEnabled              = [bool]$st.AMServiceEnabled
                antivirusEnabled              = [bool]$st.AntivirusEnabled
                antispywareEnabled            = [bool]$st.AntispywareEnabled
                realTimeProtectionEnabled     = [bool]$st.RealTimeProtectionEnabled
                behaviorMonitorEnabled        = [bool]$st.BehaviorMonitorEnabled
                ioavProtectionEnabled         = [bool]$st.IoavProtectionEnabled
                niseEnabled                   = [bool]$st.NISEnabled
                isTamperProtected             = if ($null -ne $st.PSObject.Properties['IsTamperProtected']) { [bool]$st.IsTamperProtected } else { $null }
                tamperProtectionSource        = if ($null -ne $st.PSObject.Properties['TamperProtectionSource']) { Sanitize-String -Value $st.TamperProtectionSource -MaxLen 64 } else { $null }
                amRunningMode                 = if ($null -ne $st.PSObject.Properties['AMRunningMode']) { Sanitize-String -Value $st.AMRunningMode -MaxLen 64 } else { $null }
                antivirusSignatureAge         = if ($null -ne $st.AntivirusSignatureAge) { [int]$st.AntivirusSignatureAge } else { $null }
                antivirusSignatureLastUpdated = $sigLastUpdated
                antivirusSignatureVersion     = Sanitize-String -Value $st.AntivirusSignatureVersion -MaxLen 48
            }
        } catch {
            $defenderSection.status = 'partial'
            Add-CollectionError -Section 'defender' -Item 'Get-MpComputerStatus' -Code 'DEFENDER_STATUS_FAILED' -Message $_.Exception.Message
        }

        try {
            $pref = Get-MpPreference -ErrorAction Stop
            $asrIds = @($pref.AttackSurfaceReductionRules_Ids)
            $asrActions = @($pref.AttackSurfaceReductionRules_Actions)
            $asrList = New-Object System.Collections.Generic.List[object]
            $pairCount = [Math]::Min([Math]::Min($asrIds.Count, $asrActions.Count), $MAX_ASR_RULES)
            for ($i = 0; $i -lt $pairCount; $i++) {
                $asrList.Add([ordered]@{
                    ruleId = Sanitize-String -Value $asrIds[$i] -MaxLen 64
                    action = [int]$asrActions[$i]
                }) | Out-Null
            }
            $exclPaths = @($pref.ExclusionPath | Where-Object { $_ } | Select-Object -First $MAX_EXCLUSIONS | ForEach-Object { Sanitize-String -Value $_ -MaxLen 200 })
            $exclExts  = @($pref.ExclusionExtension | Where-Object { $_ } | Select-Object -First $MAX_EXCLUSIONS | ForEach-Object { Sanitize-String -Value $_ -MaxLen 32 })
            $exclProcs = @($pref.ExclusionProcess | Where-Object { $_ } | Select-Object -First $MAX_EXCLUSIONS | ForEach-Object { Sanitize-String -Value $_ -MaxLen 128 })

            $defenderSection.preferences = [ordered]@{
                mapsReporting            = if ($null -ne $pref.MAPSReporting) { [int]$pref.MAPSReporting } else { $null }
                submitSamplesConsent     = if ($null -ne $pref.SubmitSamplesConsent) { [int]$pref.SubmitSamplesConsent } else { $null }
                puaProtection            = if ($null -ne $pref.PUAProtection) { [int]$pref.PUAProtection } else { $null }
                disableRealtimeMonitoring = [bool]$pref.DisableRealtimeMonitoring
                disableBehaviorMonitoring = [bool]$pref.DisableBehaviorMonitoring
                asrRules                 = @($asrList)
                exclusionPaths           = @($exclPaths)
                exclusionExtensions      = @($exclExts)
                exclusionProcesses       = @($exclProcs)
                exclusionsTruncated      = (@($pref.ExclusionPath).Count -gt $MAX_EXCLUSIONS -or @($pref.ExclusionExtension).Count -gt $MAX_EXCLUSIONS -or @($pref.ExclusionProcess).Count -gt $MAX_EXCLUSIONS)
            }
        } catch {
            $defenderSection.status = 'partial'
            Add-CollectionError -Section 'defender' -Item 'Get-MpPreference' -Code 'DEFENDER_PREF_FAILED' -Message $_.Exception.Message
        }
    } else {
        $defenderSection.status = 'unavailable'
        Add-CollectionError -Section 'defender' -Item 'DefenderModule' -Code 'CMDLET_UNAVAILABLE' -Message 'Defender PowerShell module (Get-MpComputerStatus) is not installed or available on this host.'
    }
}

# ---------------------------------------------------------------------------
# 5. Module Section: Windows Defender Firewall Profile & Inbound Policy
#    (win_firewall_profile_posture)
# ---------------------------------------------------------------------------
$firewallSection = [ordered]@{
    status                    = 'ok'
    service                   = Get-ServiceStateSafe -Name 'MpsSvc'
    netSecurityAvailable      = $false
    effectiveProfiles         = @()
    localProfiles             = @()
    enabledInboundAllowRules  = @()
    inboundRulesTruncated     = $false
}

if (-not (Test-BudgetExceeded)) {
    if (Get-Command -Name 'Get-NetFirewallProfile' -ErrorAction SilentlyContinue) {
        $firewallSection.netSecurityAvailable = $true
        try {
            $effProfs = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
            $effList = New-Object System.Collections.Generic.List[object]
            foreach ($p in $effProfs) {
                $effList.Add([ordered]@{
                    name                  = [string]$p.Name
                    enabled               = if ($null -ne $p.Enabled) { [string]$p.Enabled } else { 'NotConfigured' }
                    defaultInboundAction  = [string]$p.DefaultInboundAction
                    defaultOutboundAction = [string]$p.DefaultOutboundAction
                    logBlocked            = [string]$p.LogBlocked
                    logAllowed            = [string]$p.LogAllowed
                    logMaxSizeKilobytes   = if ($null -ne $p.LogMaxSizeKilobytes) { [int]$p.LogMaxSizeKilobytes } else { $null }
                    policyStore           = 'ActiveStore'
                }) | Out-Null
            }
            $firewallSection.effectiveProfiles = @($effList)
        } catch {
            $firewallSection.status = 'partial'
            Add-CollectionError -Section 'firewall' -Item 'Get-NetFirewallProfile(ActiveStore)' -Code 'FW_ACTIVE_STORE_FAILED' -Message $_.Exception.Message
        }

        try {
            $locProfs = @(Get-NetFirewallProfile -PolicyStore PersistentStore -ErrorAction Stop)
            $locList = New-Object System.Collections.Generic.List[object]
            foreach ($p in $locProfs) {
                $locList.Add([ordered]@{
                    name                  = [string]$p.Name
                    enabled               = if ($null -ne $p.Enabled) { [string]$p.Enabled } else { 'NotConfigured' }
                    defaultInboundAction  = [string]$p.DefaultInboundAction
                    defaultOutboundAction = [string]$p.DefaultOutboundAction
                    logBlocked            = [string]$p.LogBlocked
                    logAllowed            = [string]$p.LogAllowed
                    logMaxSizeKilobytes   = if ($null -ne $p.LogMaxSizeKilobytes) { [int]$p.LogMaxSizeKilobytes } else { $null }
                    policyStore           = 'PersistentStore'
                }) | Out-Null
            }
            $firewallSection.localProfiles = @($locList)
        } catch {
            Add-CollectionError -Section 'firewall' -Item 'Get-NetFirewallProfile(PersistentStore)' -Code 'FW_LOCAL_STORE_FAILED' -Message $_.Exception.Message
        }

        try {
            $rawRules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Action Allow -Enabled True -ErrorAction Stop)
            if ($rawRules.Count -gt $MAX_FW_RULES) { $firewallSection.inboundRulesTruncated = $true }
            $ruleList = New-Object System.Collections.Generic.List[object]
            foreach ($r in ($rawRules | Select-Object -First $MAX_FW_RULES)) {
                $pf = $null; $af = $null
                try { $pf = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $r -ErrorAction SilentlyContinue } catch {}
                try { $af = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $r -ErrorAction SilentlyContinue } catch {}
                $ruleList.Add([ordered]@{
                    name          = Sanitize-String -Value $r.Name -MaxLen 128
                    displayName   = Sanitize-String -Value $r.DisplayName -MaxLen 128
                    profile       = [string]$r.Profile
                    policyStoreSource = if ($null -ne $r.PSObject.Properties['PolicyStoreSourceType']) { [string]$r.PolicyStoreSourceType } else { 'Unknown' }
                    protocol      = if ($null -ne $pf) { [string]$pf.Protocol } else { 'Any' }
                    localPort     = if ($null -ne $pf) { Sanitize-String -Value (@($pf.LocalPort) -join ',') -MaxLen 128 } else { 'Any' }
                    remoteAddress = if ($null -ne $af) { Sanitize-String -Value (@($af.RemoteAddress) -join ',') -MaxLen 160 } else { 'Any' }
                }) | Out-Null
            }
            $firewallSection.enabledInboundAllowRules = @($ruleList)
        } catch {
            $firewallSection.status = 'partial'
            Add-CollectionError -Section 'firewall' -Item 'Get-NetFirewallRule' -Code 'FW_RULES_QUERY_FAILED' -Message $_.Exception.Message
        }
    } else {
        $firewallSection.status = 'unavailable'
        Add-CollectionError -Section 'firewall' -Item 'NetSecurity' -Code 'CMDLET_UNAVAILABLE' -Message 'NetSecurity PowerShell module is unavailable.'
    }
}

# ---------------------------------------------------------------------------
# 6. Module Section: BitLocker Drive Encryption & TPM Posture
#    (win_bitlocker_volume_encryption) — NEVER collects recovery passwords!
# ---------------------------------------------------------------------------
$bitlockerSection = [ordered]@{
    status                 = 'ok'
    bitlockerCmdletPresent = $false
    volumes                = @()
    tpm                    = [ordered]@{
        collected   = $false
        tpmPresent  = $null
        tpmReady    = $null
        tpmEnabled  = $null
        tpmActivated = $null
        specVersion = $null
    }
    secureBoot             = [ordered]@{
        collected = $false
        supported = $null
        enabled   = $null
    }
}

if (-not (Test-BudgetExceeded)) {
    if (Get-Command -Name 'Get-BitLockerVolume' -ErrorAction SilentlyContinue) {
        $bitlockerSection.bitlockerCmdletPresent = $true
        try {
            $vols = @(Get-BitLockerVolume -ErrorAction Stop | Select-Object -First $MAX_VOLUMES)
            $volList = New-Object System.Collections.Generic.List[object]
            foreach ($v in $vols) {
                # STRICT: Export protector TYPES only; NEVER touch KeyProtector.RecoveryPassword!
                $protectorTypes = @($v.KeyProtector | ForEach-Object { [string]$_.KeyProtectorType } | Select-Object -Unique)
                $volList.Add([ordered]@{
                    mountPoint                    = Sanitize-String -Value $v.MountPoint -MaxLen 32
                    volumeType                    = [string]$v.VolumeType
                    volumeStatus                  = [string]$v.VolumeStatus
                    protectionStatus              = [string]$v.ProtectionStatus
                    encryptionMethod              = [string]$v.EncryptionMethod
                    encryptionPercentage          = if ($null -ne $v.EncryptionPercentage) { [int]$v.EncryptionPercentage } else { $null }
                    lockStatus                    = [string]$v.LockStatus
                    keyProtectorTypes             = @($protectorTypes)
                    hasRecoveryPasswordProtector  = ($protectorTypes -contains 'RecoveryPassword')
                }) | Out-Null
            }
            $bitlockerSection.volumes = @($volList)
        } catch {
            $bitlockerSection.status = 'partial'
            Add-CollectionError -Section 'bitlocker' -Item 'Get-BitLockerVolume' -Code 'BITLOCKER_QUERY_FAILED' -Message $_.Exception.Message
        }
    } else {
        $bitlockerSection.status = 'unavailable'
        Add-CollectionError -Section 'bitlocker' -Item 'BitLockerModule' -Code 'CMDLET_UNAVAILABLE' -Message 'BitLocker PowerShell module (Get-BitLockerVolume) is not installed or requires BitLocker feature.'
    }

    # TPM readiness (metadata only)
    if (Get-Command -Name 'Get-Tpm' -ErrorAction SilentlyContinue) {
        try {
            $tpm = Get-Tpm -ErrorAction Stop
            $bitlockerSection.tpm.collected = $true
            $bitlockerSection.tpm.tpmPresent = [bool]$tpm.TpmPresent
            $bitlockerSection.tpm.tpmReady = [bool]$tpm.TpmReady
            $bitlockerSection.tpm.tpmEnabled = [bool]$tpm.TpmEnabled
            $bitlockerSection.tpm.tpmActivated = [bool]$tpm.TpmActivated
            try {
                $cimTpm = Get-CimInstance -Namespace 'root/cimv2/Security/MicrosoftTpm' -ClassName 'Win32_Tpm' -ErrorAction SilentlyContinue
                if ($null -ne $cimTpm -and $null -ne $cimTpm.SpecVersion) {
                    $bitlockerSection.tpm.specVersion = Sanitize-String -Value $cimTpm.SpecVersion -MaxLen 32
                }
            } catch {}
        } catch {
            Add-CollectionError -Section 'bitlocker' -Item 'Get-Tpm' -Code 'TPM_QUERY_FAILED' -Message $_.Exception.Message
        }
    } else {
        Add-CollectionError -Section 'bitlocker' -Item 'Get-Tpm' -Code 'CMDLET_UNAVAILABLE' -Message 'TrustedPlatformModule cmdlet (Get-Tpm) is unavailable.'
    }

    # Secure Boot state (metadata only)
    if (Get-Command -Name 'Confirm-SecureBootUEFI' -ErrorAction SilentlyContinue) {
        try {
            $sb = Confirm-SecureBootUEFI -ErrorAction Stop
            $bitlockerSection.secureBoot.collected = $true
            $bitlockerSection.secureBoot.supported = $true
            $bitlockerSection.secureBoot.enabled = [bool]$sb
        } catch {
            $msg = $_.Exception.Message
            if ($msg -match 'Cmdlet not supported on this platform|not supported') {
                $bitlockerSection.secureBoot.collected = $true
                $bitlockerSection.secureBoot.supported = $false
                $bitlockerSection.secureBoot.enabled = $false
            } else {
                Add-CollectionError -Section 'bitlocker' -Item 'Confirm-SecureBootUEFI' -Code 'SECUREBOOT_QUERY_FAILED' -Message $msg
            }
        }
    } else {
        Add-CollectionError -Section 'bitlocker' -Item 'Confirm-SecureBootUEFI' -Code 'CMDLET_UNAVAILABLE' -Message 'Confirm-SecureBootUEFI cmdlet is unavailable.'
    }
}

# ---------------------------------------------------------------------------
# 7. Module Section: SMB Protocol & Signing (win_smb_protocol_signing)
# ---------------------------------------------------------------------------
$smbSection = [ordered]@{
    status           = 'ok'
    smb1FeatureState = 'Unknown'
    smb1DriverStart  = $null
    server           = [ordered]@{
        cmdletAvailable = $false
        cmdletCollected = $false
        effective       = [ordered]@{
            enableSmb1Protocol       = $null
            enableSmb2Protocol       = $null
            requireSecuritySignature = $null
            enableSecuritySignature  = $null
            encryptData              = $null
            rejectUnencryptedAccess  = $null
            auditSmb1Access          = $null
        }
        registry        = [ordered]@{
            requireSecuritySignature = $null
            enableSecuritySignature  = $null
            smb1                     = $null
            encryptData              = $null
            restrictNullSessAccess   = $null
        }
    }
    client           = [ordered]@{
        cmdletAvailable = $false
        cmdletCollected = $false
        effective       = [ordered]@{
            requireSecuritySignature = $null
            enableSecuritySignature  = $null
            allowInsecureGuestAuth   = $null
            requireEncryption        = $null
        }
        registry        = [ordered]@{
            requireSecuritySignature = $null
            enableSecuritySignature  = $null
            allowInsecureGuestAuth   = $null
        }
    }
}

if (-not (Test-BudgetExceeded)) {
    # Read-only registry values (LanmanServer, LanmanWorkstation, mrxsmb10)
    $srvRegPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    $cliRegPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
    $mrxPath    = 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10'

    $v = Get-RegistryValueSafe -Path $srvRegPath -Name 'RequireSecuritySignature'
    if ($null -ne $v) { $smbSection.server.registry.requireSecuritySignature = [int]$v }
    $v = Get-RegistryValueSafe -Path $srvRegPath -Name 'EnableSecuritySignature'
    if ($null -ne $v) { $smbSection.server.registry.enableSecuritySignature = [int]$v }
    $v = Get-RegistryValueSafe -Path $srvRegPath -Name 'SMB1'
    if ($null -ne $v) { $smbSection.server.registry.smb1 = [int]$v }
    $v = Get-RegistryValueSafe -Path $srvRegPath -Name 'EncryptData'
    if ($null -ne $v) { $smbSection.server.registry.encryptData = [int]$v }
    $v = Get-RegistryValueSafe -Path $srvRegPath -Name 'RestrictNullSessAccess'
    if ($null -ne $v) { $smbSection.server.registry.restrictNullSessAccess = [int]$v }

    $v = Get-RegistryValueSafe -Path $cliRegPath -Name 'RequireSecuritySignature'
    if ($null -ne $v) { $smbSection.client.registry.requireSecuritySignature = [int]$v }
    $v = Get-RegistryValueSafe -Path $cliRegPath -Name 'EnableSecuritySignature'
    if ($null -ne $v) { $smbSection.client.registry.enableSecuritySignature = [int]$v }
    $v = Get-RegistryValueSafe -Path $cliRegPath -Name 'AllowInsecureGuestAuth'
    if ($null -ne $v) { $smbSection.client.registry.allowInsecureGuestAuth = [int]$v }

    $v = Get-RegistryValueSafe -Path $mrxPath -Name 'Start'
    if ($null -ne $v) { $smbSection.smb1DriverStart = [int]$v }

    if (Get-Command -Name 'Get-SmbServerConfiguration' -ErrorAction SilentlyContinue) {
        $smbSection.server.cmdletAvailable = $true
        try {
            $sc = Get-SmbServerConfiguration -ErrorAction Stop
            $smbSection.server.cmdletCollected = $true
            $smbSection.server.effective.enableSmb1Protocol       = if ($null -ne $sc.PSObject.Properties['EnableSMB1Protocol']) { [bool]$sc.EnableSMB1Protocol } else { $null }
            $smbSection.server.effective.enableSmb2Protocol       = if ($null -ne $sc.PSObject.Properties['EnableSMB2Protocol']) { [bool]$sc.EnableSMB2Protocol } else { $null }
            $smbSection.server.effective.requireSecuritySignature = [bool]$sc.RequireSecuritySignature
            $smbSection.server.effective.enableSecuritySignature  = [bool]$sc.EnableSecuritySignature
            $smbSection.server.effective.encryptData              = if ($null -ne $sc.PSObject.Properties['EncryptData']) { [bool]$sc.EncryptData } else { $null }
            $smbSection.server.effective.rejectUnencryptedAccess  = if ($null -ne $sc.PSObject.Properties['RejectUnencryptedAccess']) { [bool]$sc.RejectUnencryptedAccess } else { $null }
            $smbSection.server.effective.auditSmb1Access          = if ($null -ne $sc.PSObject.Properties['AuditSmb1Access']) { [bool]$sc.AuditSmb1Access } else { $null }
        } catch {
            $smbSection.status = 'partial'
            Add-CollectionError -Section 'smb' -Item 'Get-SmbServerConfiguration' -Code 'SMB_SERVER_QUERY_FAILED' -Message $_.Exception.Message
        }
    } else {
        Add-CollectionError -Section 'smb' -Item 'Get-SmbServerConfiguration' -Code 'CMDLET_UNAVAILABLE' -Message 'SmbShare Get-SmbServerConfiguration cmdlet is unavailable on this host.'
    }

    if (Get-Command -Name 'Get-SmbClientConfiguration' -ErrorAction SilentlyContinue) {
        $smbSection.client.cmdletAvailable = $true
        try {
            $cc = Get-SmbClientConfiguration -ErrorAction Stop
            $smbSection.client.cmdletCollected = $true
            $smbSection.client.effective.requireSecuritySignature = [bool]$cc.RequireSecuritySignature
            $smbSection.client.effective.enableSecuritySignature  = [bool]$cc.EnableSecuritySignature
            $smbSection.client.effective.allowInsecureGuestAuth   = if ($null -ne $cc.PSObject.Properties['AllowInsecureGuestAuth']) { [bool]$cc.AllowInsecureGuestAuth } else { $null }
            $smbSection.client.effective.requireEncryption        = if ($null -ne $cc.PSObject.Properties['RequireEncryption']) { [bool]$cc.RequireEncryption } else { $null }
        } catch {
            $smbSection.status = 'partial'
            Add-CollectionError -Section 'smb' -Item 'Get-SmbClientConfiguration' -Code 'SMB_CLIENT_QUERY_FAILED' -Message $_.Exception.Message
        }
    } else {
        Add-CollectionError -Section 'smb' -Item 'Get-SmbClientConfiguration' -Code 'CMDLET_UNAVAILABLE' -Message 'SmbShare Get-SmbClientConfiguration cmdlet is unavailable on this host.'
    }

    # Optional SMBv1 Windows feature state (read-only, admin-gated)
    if ($isAdmin) {
        try {
            if (Get-Command -Name 'Get-WindowsFeature' -ErrorAction SilentlyContinue) {
                $wf = Get-WindowsFeature -Name 'FS-SMB1' -ErrorAction SilentlyContinue
                if ($null -ne $wf) { $smbSection.smb1FeatureState = [string]$wf.InstallState }
            } elseif (Get-Command -Name 'Get-WindowsOptionalFeature' -ErrorAction SilentlyContinue) {
                $of = Get-WindowsOptionalFeature -Online -FeatureName 'SMB1Protocol' -ErrorAction SilentlyContinue
                if ($null -ne $of) { $smbSection.smb1FeatureState = [string]$of.State }
            }
        } catch {
            Add-CollectionError -Section 'smb' -Item 'SMB1Feature' -Code 'FEATURE_QUERY_FAILED' -Message $_.Exception.Message
        }
    }
}

# ---------------------------------------------------------------------------
# 8. Module Section: Advanced Audit & Event Log Policy (win_audit_logging_policy)
#    NEVER exports event log entries — policy & channel sizing metadata only
# ---------------------------------------------------------------------------
$auditSection = [ordered]@{
    status                        = 'ok'
    auditpolCollected             = $false
    auditpolTruncated             = $false
    forceSubcategoryOverride      = $null
    processCreationIncludeCmdLine = $null
    subcategories                 = @()
    eventLogs                     = @()
}

if (-not (Test-BudgetExceeded)) {
    $v = Get-RegistryValueSafe -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'SCENoApplyLegacyAuditPolicy'
    if ($null -ne $v) { $auditSection.forceSubcategoryOverride = [int]$v }

    $v = Get-RegistryValueSafe -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Name 'ProcessCreationIncludeCmdLine_Enabled'
    if ($null -ne $v) { $auditSection.processCreationIncludeCmdLine = [int]$v }

    if ($isAdmin) {
        try {
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = 'auditpol.exe'
            $psi.Arguments = '/get /category:* /r'
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError = $true
            $psi.UseShellExecute = $false
            $psi.CreateNoWindow = $true
            $proc = [System.Diagnostics.Process]::Start($psi)
            $stdout = $proc.StandardOutput.ReadToEnd()
            if ($proc.WaitForExit(10000) -and $proc.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($stdout)) {
                $rows = @($stdout | ConvertFrom-Csv)
                if ($rows.Count -gt $MAX_AUDIT_SUBCATS) { $auditSection.auditpolTruncated = $true }
                $subList = New-Object System.Collections.Generic.List[object]
                foreach ($row in ($rows | Select-Object -First $MAX_AUDIT_SUBCATS)) {
                    $subName = $row.PSObject.Properties['Subcategory']
                    $subGuid = $row.PSObject.Properties['Subcategory GUID']
                    $incSet  = $row.PSObject.Properties['Inclusion Setting']
                    $catName = $row.PSObject.Properties['Policy Target']
                    if ($null -ne $subName -and -not [string]::IsNullOrWhiteSpace([string]$subName.Value)) {
                        $subList.Add([ordered]@{
                            category         = if ($null -ne $catName) { Sanitize-String -Value $catName.Value -MaxLen 64 } else { 'System' }
                            subcategory      = Sanitize-String -Value $subName.Value -MaxLen 96
                            subcategoryGuid  = if ($null -ne $subGuid) { Sanitize-String -Value $subGuid.Value -MaxLen 64 } else { '' }
                            inclusionSetting = if ($null -ne $incSet) { Sanitize-String -Value $incSet.Value -MaxLen 64 } else { '' }
                        }) | Out-Null
                    }
                }
                $auditSection.subcategories = @($subList)
                $auditSection.auditpolCollected = ($subList.Count -gt 0)
            } else {
                $auditSection.status = 'partial'
                Add-CollectionError -Section 'audit' -Item 'auditpol' -Code 'AUDITPOL_FAILED' -Message 'auditpol /get /category:* /r did not complete cleanly.'
            }
        } catch {
            $auditSection.status = 'partial'
            Add-CollectionError -Section 'audit' -Item 'auditpol' -Code 'AUDITPOL_ERROR' -Message $_.Exception.Message
        }
    } else {
        $auditSection.status = 'partial'
        Add-CollectionError -Section 'audit' -Item 'auditpol' -Code 'PRIVILEGE_REQUIRED' -Message 'Administrator privileges required to query advanced audit policy via auditpol /get /category:*.'
    }

    # Event Log channel configuration metadata only (Security, System, Application)
    $logList = New-Object System.Collections.Generic.List[object]
    foreach ($logName in @('Security', 'System', 'Application')) {
        try {
            $logMeta = Get-WinEvent -ListLog $logName -ErrorAction Stop
            $logList.Add([ordered]@{
                logName          = $logName
                collected        = $true
                isEnabled        = [bool]$logMeta.IsEnabled
                maximumSizeBytes = [int64]$logMeta.MaximumSizeInBytes
                logMode          = [string]$logMeta.LogMode
            }) | Out-Null
        } catch {
            $regMax = Get-RegistryValueSafe -Path "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\$logName" -Name 'MaxSize'
            if ($null -ne $regMax) {
                $logList.Add([ordered]@{
                    logName          = $logName
                    collected        = $true
                    isEnabled        = $true
                    maximumSizeBytes = [int64]$regMax
                    logMode          = 'RegistryFallback'
                }) | Out-Null
            } else {
                $logList.Add([ordered]@{
                    logName          = $logName
                    collected        = $false
                    isEnabled        = $null
                    maximumSizeBytes = $null
                    logMode          = 'Unavailable'
                }) | Out-Null
                Add-CollectionError -Section 'audit' -Item "EventLog:$logName" -Code 'EVENTLOG_META_FAILED' -Message $_.Exception.Message
            }
        }
    }
    $auditSection.eventLogs = @($logList)
}

# ---------------------------------------------------------------------------
# 9. Module Section: PowerShell Logging & Constrained Mode
#    (win_powershell_logging_constrained_mode) — NEVER collects history/scripts
# ---------------------------------------------------------------------------
$psSection = [ordered]@{
    status          = 'ok'
    runtimeMetadata = [ordered]@{
        psVersion     = [string]$PSVersionTable.PSVersion
        psEdition     = if ($null -ne $PSVersionTable['PSEdition']) { [string]$PSVersionTable['PSEdition'] } else { 'Desktop' }
        pwshInstalled = [bool](Test-Path -LiteralPath "$env:ProgramFiles\PowerShell\7\pwsh.exe")
    }
    psV2Engine      = [ordered]@{
        featureState           = 'Unknown'
        registryVersionPresent = [bool](Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine')
        collectionMethod       = 'uncollected'
    }
    scriptBlockLogging = [ordered]@{
        enableScriptBlockLogging           = $null
        enableScriptBlockInvocationLogging = $null
        wow64EnableScriptBlockLogging      = $null
        psCoreEnableScriptBlockLogging     = $null
    }
    moduleLogging   = [ordered]@{
        enableModuleLogging       = $null
        moduleNamesCount          = 0
        includesWildcard          = $false
        psCoreEnableModuleLogging = $null
    }
    transcription   = [ordered]@{
        enableTranscripting       = $null
        enableInvocationHeader    = $null
        outputDirectoryConfigured = $false
    }
    languageModeAndExecution = [ordered]@{
        systemPsLockdownPolicy         = $null
        appLockerScriptEnforcementMode = $null
        umciEnforcementStatus          = $null
        observedProcessLanguageMode    = [string]$ExecutionContext.SessionState.LanguageMode
        isProcessLocalOnly             = $true
        machinePolicyExecutionPolicy   = $null
        localMachineExecutionPolicy    = $null
    }
}

if (-not (Test-BudgetExceeded)) {
    $psPolicyBase    = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
    $psWowPolicyBase = 'HKLM:\SOFTWARE\Wow6432Node\Policies\Microsoft\Windows\PowerShell'
    $psCoreBase      = 'HKLM:\SOFTWARE\Policies\Microsoft\PowerShellCore'

    $v = Get-RegistryValueSafe -Path "$psPolicyBase\ScriptBlockLogging" -Name 'EnableScriptBlockLogging'
    if ($null -ne $v) { $psSection.scriptBlockLogging.enableScriptBlockLogging = [int]$v }
    $v = Get-RegistryValueSafe -Path "$psPolicyBase\ScriptBlockLogging" -Name 'EnableScriptBlockInvocationLogging'
    if ($null -ne $v) { $psSection.scriptBlockLogging.enableScriptBlockInvocationLogging = [int]$v }
    $v = Get-RegistryValueSafe -Path "$psWowPolicyBase\ScriptBlockLogging" -Name 'EnableScriptBlockLogging'
    if ($null -ne $v) { $psSection.scriptBlockLogging.wow64EnableScriptBlockLogging = [int]$v }
    $v = Get-RegistryValueSafe -Path "$psCoreBase\ScriptBlockLogging" -Name 'EnableScriptBlockLogging'
    if ($null -ne $v) { $psSection.scriptBlockLogging.psCoreEnableScriptBlockLogging = [int]$v }

    $v = Get-RegistryValueSafe -Path "$psPolicyBase\ModuleLogging" -Name 'EnableModuleLogging'
    if ($null -ne $v) { $psSection.moduleLogging.enableModuleLogging = [int]$v }
    $v = Get-RegistryValueSafe -Path "$psCoreBase\ModuleLogging" -Name 'EnableModuleLogging'
    if ($null -ne $v) { $psSection.moduleLogging.psCoreEnableModuleLogging = [int]$v }
    try {
        $modNamesPath = "$psPolicyBase\ModuleLogging\ModuleNames"
        if (Test-Path -LiteralPath $modNamesPath) {
            $modProps = Get-ItemProperty -LiteralPath $modNamesPath -ErrorAction Stop
            $names = @($modProps.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' })
            $psSection.moduleLogging.moduleNamesCount = $names.Count
            $psSection.moduleLogging.includesWildcard = [bool]($names | Where-Object { $_.Name -eq '*' -or [string]$_.Value -eq '*' })
        }
    } catch {}

    $v = Get-RegistryValueSafe -Path "$psPolicyBase\Transcription" -Name 'EnableTranscripting'
    if ($null -ne $v) { $psSection.transcription.enableTranscripting = [int]$v }
    $v = Get-RegistryValueSafe -Path "$psPolicyBase\Transcription" -Name 'EnableInvocationHeader'
    if ($null -ne $v) { $psSection.transcription.enableInvocationHeader = [int]$v }
    $outDir = Get-RegistryValueSafe -Path "$psPolicyBase\Transcription" -Name 'OutputDirectory'
    if ($null -ne $outDir -and -not [string]::IsNullOrWhiteSpace([string]$outDir)) {
        $psSection.transcription.outputDirectoryConfigured = $true
    }

    $v = Get-RegistryValueSafe -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -Name '__PSLockdownPolicy'
    if ($null -ne $v) { $psSection.languageModeAndExecution.systemPsLockdownPolicy = Sanitize-String -Value $v -MaxLen 32 }

    $v = Get-RegistryValueSafe -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SrpV2\Script' -Name 'EnforcementMode'
    if ($null -ne $v) { $psSection.languageModeAndExecution.appLockerScriptEnforcementMode = [int]$v }

    $v = Get-RegistryValueSafe -Path $psPolicyBase -Name 'ExecutionPolicy'
    if ($null -ne $v) { $psSection.languageModeAndExecution.machinePolicyExecutionPolicy = Sanitize-String -Value $v -MaxLen 48 }
    $v = Get-RegistryValueSafe -Path 'HKLM:\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell' -Name 'ExecutionPolicy'
    if ($null -ne $v) { $psSection.languageModeAndExecution.localMachineExecutionPolicy = Sanitize-String -Value $v -MaxLen 48 }

    if ($isAdmin) {
        try {
            if (Get-Command -Name 'Get-WindowsFeature' -ErrorAction SilentlyContinue) {
                $v2f = Get-WindowsFeature -Name 'PowerShell-V2' -ErrorAction SilentlyContinue
                if ($null -ne $v2f) {
                    $psSection.psV2Engine.featureState = [string]$v2f.InstallState
                    $psSection.psV2Engine.collectionMethod = 'Get-WindowsFeature'
                }
            } elseif (Get-Command -Name 'Get-WindowsOptionalFeature' -ErrorAction SilentlyContinue) {
                $v2o = Get-WindowsOptionalFeature -Online -FeatureName 'MicrosoftWindowsPowerShellV2' -ErrorAction SilentlyContinue
                if ($null -ne $v2o) {
                    $psSection.psV2Engine.featureState = [string]$v2o.State
                    $psSection.psV2Engine.collectionMethod = 'Get-WindowsOptionalFeature'
                }
            }
        } catch {
            Add-CollectionError -Section 'powershell' -Item 'PSv2Feature' -Code 'FEATURE_QUERY_FAILED' -Message $_.Exception.Message
        }
    }
}

# ---------------------------------------------------------------------------
# 10. Module Section: LSA Protection, WDigest & Credential Guard
#     (win_lsa_credential_guard) — ZERO memory/process/SAM/DPAPI access
# ---------------------------------------------------------------------------
$lsaSection = [ordered]@{
    status            = 'ok'
    lsaRegistry       = [ordered]@{
        runAsPpl             = $null
        runAsPplBoot         = $null
        lsaCfgFlags          = $null
        noLmHash             = $null
        lmCompatibilityLevel = $null
    }
    deviceGuardPolicy = [ordered]@{
        enableVirtualizationBasedSecurity = $null
        requirePlatformSecurityFeatures   = $null
        lsaCfgFlags                       = $null
    }
    wdigest           = [ordered]@{
        useLogonCredential = $null
    }
    winlogon          = [ordered]@{
        cachedLogonsCount = $null
    }
    deviceGuardRuntime = [ordered]@{
        cimAvailable                = $false
        vbsStatus                   = $null
        securityServicesConfigured  = @()
        securityServicesRunning     = @()
        availableSecurityProperties = @()
        requiredSecurityProperties  = @()
    }
    hardwareSupport   = [ordered]@{
        tpmPresent          = $bitlockerSection.tpm.tpmPresent
        tpmReady            = $bitlockerSection.tpm.tpmReady
        tpmSpecVersion      = $bitlockerSection.tpm.specVersion
        secureBootSupported = $bitlockerSection.secureBoot.supported
        secureBootEnabled   = $bitlockerSection.secureBoot.enabled
        hypervisorPresent   = $null
    }
}

if (-not (Test-BudgetExceeded)) {
    $lsaRegPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $dgPolPath  = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard'
    $wdPath     = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
    $wlPath     = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'

    $v = Get-RegistryValueSafe -Path $lsaRegPath -Name 'RunAsPPL'
    if ($null -ne $v) { $lsaSection.lsaRegistry.runAsPpl = [int]$v }
    $v = Get-RegistryValueSafe -Path $lsaRegPath -Name 'RunAsPPLBoot'
    if ($null -ne $v) { $lsaSection.lsaRegistry.runAsPplBoot = [int]$v }
    $v = Get-RegistryValueSafe -Path $lsaRegPath -Name 'LsaCfgFlags'
    if ($null -ne $v) { $lsaSection.lsaRegistry.lsaCfgFlags = [int]$v }
    $v = Get-RegistryValueSafe -Path $lsaRegPath -Name 'NoLMHash'
    if ($null -ne $v) { $lsaSection.lsaRegistry.noLmHash = [int]$v }
    $v = Get-RegistryValueSafe -Path $lsaRegPath -Name 'LmCompatibilityLevel'
    if ($null -ne $v) { $lsaSection.lsaRegistry.lmCompatibilityLevel = [int]$v }

    $v = Get-RegistryValueSafe -Path $dgPolPath -Name 'EnableVirtualizationBasedSecurity'
    if ($null -ne $v) { $lsaSection.deviceGuardPolicy.enableVirtualizationBasedSecurity = [int]$v }
    $v = Get-RegistryValueSafe -Path $dgPolPath -Name 'RequirePlatformSecurityFeatures'
    if ($null -ne $v) { $lsaSection.deviceGuardPolicy.requirePlatformSecurityFeatures = [int]$v }
    $v = Get-RegistryValueSafe -Path $dgPolPath -Name 'LsaCfgFlags'
    if ($null -ne $v) { $lsaSection.deviceGuardPolicy.lsaCfgFlags = [int]$v }

    $v = Get-RegistryValueSafe -Path $wdPath -Name 'UseLogonCredential'
    if ($null -ne $v) { $lsaSection.wdigest.useLogonCredential = [int]$v }

    $v = Get-RegistryValueSafe -Path $wlPath -Name 'CachedLogonsCount'
    if ($null -ne $v) {
        $parsedCache = 0
        if ([int]::TryParse([string]$v, [ref]$parsedCache)) {
            $lsaSection.winlogon.cachedLogonsCount = $parsedCache
        }
    }

    try {
        $cs2 = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        if ($null -ne $cs2.PSObject.Properties['HypervisorPresent']) {
            $lsaSection.hardwareSupport.hypervisorPresent = [bool]$cs2.HypervisorPresent
        }
    } catch {}

    try {
        $dg = Get-CimInstance -Namespace 'root/Microsoft/Windows/DeviceGuard' -ClassName 'Win32_DeviceGuard' -ErrorAction Stop
        if ($null -ne $dg) {
            $lsaSection.deviceGuardRuntime.cimAvailable = $true
            $lsaSection.deviceGuardRuntime.vbsStatus = [int]$dg.VirtualizationBasedSecurityStatus
            $lsaSection.deviceGuardRuntime.securityServicesConfigured = @($dg.SecurityServicesConfigured | ForEach-Object { [int]$_ })
            $lsaSection.deviceGuardRuntime.securityServicesRunning = @($dg.SecurityServicesRunning | ForEach-Object { [int]$_ })
            $lsaSection.deviceGuardRuntime.availableSecurityProperties = @($dg.AvailableSecurityProperties | ForEach-Object { [int]$_ })
            $lsaSection.deviceGuardRuntime.requiredSecurityProperties = @($dg.RequiredSecurityProperties | ForEach-Object { [int]$_ })
            if ($null -ne $dg.PSObject.Properties['UsermodeCodeIntegrityPolicyEnforcementStatus']) {
                $psSection.languageModeAndExecution.umciEnforcementStatus = [int]$dg.UsermodeCodeIntegrityPolicyEnforcementStatus
            }
        }
    } catch {
        $lsaSection.status = 'partial'
        Add-CollectionError -Section 'lsa' -Item 'Win32_DeviceGuard' -Code 'DEVICEGUARD_CIM_FAILED' -Message $_.Exception.Message
    }
}

# ---------------------------------------------------------------------------
# 11. Module Section: Service Permissions & Unquoted Service Paths
#     (win_service_permissions_unquoted_paths) — Strictly Read-Only ACL Audit
# ---------------------------------------------------------------------------
function Get-NonPrivilegedWritePrincipals {
    param([string]$TargetPath)
    $result = [ordered]@{
        exists     = $false
        collected  = $false
        principals = @()
        error      = $null
    }
    if ([string]::IsNullOrWhiteSpace($TargetPath) -or -not (Test-Path -LiteralPath $TargetPath)) {
        return $result
    }
    try {
        $item = Get-Item -LiteralPath $TargetPath -Force -ErrorAction Stop
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            $result.error = 'Skipped reparse point / symlink'
            return $result
        }
        $result.exists = $true
        $acl = Get-Acl -LiteralPath $TargetPath -ErrorAction Stop
        $result.collected = $true
        $writeMask = [System.Security.AccessControl.FileSystemRights](
            [System.Security.AccessControl.FileSystemRights]::WriteData -bor
            [System.Security.AccessControl.FileSystemRights]::CreateFiles -bor
            [System.Security.AccessControl.FileSystemRights]::AppendData -bor
            [System.Security.AccessControl.FileSystemRights]::Write -bor
            [System.Security.AccessControl.FileSystemRights]::Modify -bor
            [System.Security.AccessControl.FileSystemRights]::FullControl -bor
            [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
            [System.Security.AccessControl.FileSystemRights]::TakeOwnership
        )
        $bad = New-Object System.Collections.Generic.HashSet[string]
        foreach ($ace in $acl.Access) {
            if ($ace.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
            if (([int]$ace.FileSystemRights -band [int]$writeMask) -eq 0) { continue }
            $id = [string]$ace.IdentityReference.Value
            if ($id -match '^(NT AUTHORITY\\SYSTEM|BUILTIN\\Administrators|NT SERVICE\\TrustedInstaller|CREATOR OWNER|APPLICATION PACKAGE AUTHORITY\\.*)$') {
                continue
            }
            if ($id -match '^(Everyone|BUILTIN\\Users|NT AUTHORITY\\Authenticated Users|NT AUTHORITY\\INTERACTIVE|BUILTIN\\Guests|S-1-1-0|S-1-5-11|S-1-5-32-545|S-1-5-4)$' -or
                $id -notmatch '^(NT AUTHORITY\\|NT SERVICE\\|BUILTIN\\Administrators)') {
                $bad.Add((Sanitize-String -Value $id -MaxLen 96)) | Out-Null
            }
        }
        $result.principals = @($bad)
    } catch {
        $result.error = Sanitize-String -Value $_.Exception.Message -MaxLen 160
    }
    return $result
}

$servicesSection = [ordered]@{
    status                 = 'ok'
    servicesQuerySucceeded = $false
    totalServicesCount     = 0
    inspectedServicesCount = 0
    servicesTruncated      = $false
    scmAclsSupported       = $false
    services               = @()
}

if (-not (Test-BudgetExceeded)) {
    try {
        $allSvcs = @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop |
            Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_.PathName) })
        $servicesSection.servicesQuerySucceeded = $true
        $servicesSection.totalServicesCount = $allSvcs.Count

        # Prioritize non-SystemRoot and unquoted-with-spaces services before truncating to cap
        $prioritized = @($allSvcs | Sort-Object -Property @(
            @{ Expression = { if ([string]$_.PathName -notmatch '^\s*"' -and [string]$_.PathName -match '^[A-Za-z]:\\[^\r\n"]+\s+[^\r\n"]*\.exe') { 0 } else { 1 } } },
            @{ Expression = { if ([string]$_.PathName -notmatch '(?i)C:\\Windows\\System32\\') { 0 } else { 1 } } },
            @{ Expression = { [string]$_.Name } }
        ))

        if ($prioritized.Count -gt $MAX_SERVICES) {
            $servicesSection.servicesTruncated = $true
        }

        $svcList = New-Object System.Collections.Generic.List[object]
        $dirAclCache = @{}

        foreach ($s in ($prioritized | Select-Object -First $MAX_SERVICES)) {
            if (Test-BudgetExceeded) {
                $servicesSection.servicesTruncated = $true
                break
            }
            $rawPath = [string]$s.PathName
            $trimmed = $rawPath.Trim()
            $resolvedExe = $null
            if ($trimmed.StartsWith('"')) {
                $qIdx = $trimmed.IndexOf('"', 1)
                if ($qIdx -gt 1) { $resolvedExe = $trimmed.Substring(1, $qIdx - 1).Trim() }
            } elseif ($trimmed -match '^([A-Za-z]:\\[^\r\n"]+?\.exe)(?:\s|$)') {
                $resolvedExe = $Matches[1].Trim()
            } else {
                $resolvedExe = ($trimmed -split '\s+')[0]
            }

            if ($null -ne $resolvedExe) {
                $resolvedExe = [System.Environment]::ExpandEnvironmentVariables($resolvedExe)
            }

            $binAcl = if ($null -ne $resolvedExe) { Get-NonPrivilegedWritePrincipals -TargetPath $resolvedExe } else { @{ exists = $false; collected = $false; principals = @(); error = $null } }
            $parentDir = if ($null -ne $resolvedExe) { try { Split-Path -Path $resolvedExe -Parent } catch { $null } } else { $null }
            $parentAcl = @{ exists = $false; collected = $false; principals = @(); error = $null }
            if (-not [string]::IsNullOrWhiteSpace($parentDir)) {
                $pKey = $parentDir.ToLowerInvariant()
                if (-not $dirAclCache.ContainsKey($pKey)) {
                    $dirAclCache[$pKey] = Get-NonPrivilegedWritePrincipals -TargetPath $parentDir
                }
                $parentAcl = $dirAclCache[$pKey]
            }

            # Candidate directory ACLs for unquoted paths containing spaces
            $candList = New-Object System.Collections.Generic.List[object]
            if (-not $trimmed.StartsWith('"') -and $null -ne $resolvedExe -and $resolvedExe.Contains(' ')) {
                $seenDirs = New-Object System.Collections.Generic.HashSet[string]
                for ($ci = 0; $ci -lt $resolvedExe.Length; $ci++) {
                    if ($resolvedExe[$ci] -eq ' ') {
                        $prefix = $resolvedExe.Substring(0, $ci)
                        $slash = $prefix.LastIndexOf('\')
                        if ($slash -ge 2) {
                            $cDir = $prefix.Substring(0, $slash + 1)
                            $cKey = $cDir.ToLowerInvariant()
                            if ($seenDirs.Add($cKey)) {
                                if (-not $dirAclCache.ContainsKey($cKey)) {
                                    $dirAclCache[$cKey] = Get-NonPrivilegedWritePrincipals -TargetPath $cDir
                                }
                                $cRes = $dirAclCache[$cKey]
                                $candList.Add([ordered]@{
                                    path                          = Sanitize-String -Value $cDir -MaxLen 260
                                    exists                        = [bool]$cRes.exists
                                    aclCollected                  = [bool]$cRes.collected
                                    nonPrivilegedWritePrincipals  = @($cRes.principals)
                                    error                         = $cRes.error
                                }) | Out-Null
                            }
                        }
                    }
                }
            }

            $svcList.Add([ordered]@{
                name                                  = Sanitize-String -Value $s.Name -MaxLen 128
                displayName                           = Sanitize-String -Value $s.DisplayName -MaxLen 160
                pathName                              = Sanitize-String -Value $rawPath -MaxLen 320
                startMode                             = Sanitize-String -Value $s.StartMode -MaxLen 32
                state                                 = Sanitize-String -Value $s.State -MaxLen 32
                startName                             = Sanitize-String -Value $s.StartName -MaxLen 128
                serviceType                           = Sanitize-String -Value $s.ServiceType -MaxLen 64
                binaryPathResolved                    = Sanitize-String -Value $resolvedExe -MaxLen 260
                binaryExists                          = [bool]$binAcl.exists
                binaryAclCollected                    = [bool]$binAcl.collected
                binaryNonPrivilegedWritePrincipals    = @($binAcl.principals)
                parentDirAclCollected                 = [bool]$parentAcl.collected
                parentDirNonPrivilegedWritePrincipals = @($parentAcl.principals)
                candidateDirAcls                      = @($candList)
                scmAclCollected                       = $false
                scmNonPrivilegedModifyPrincipals      = @()
            }) | Out-Null
        }

        $servicesSection.services = @($svcList)
        $servicesSection.inspectedServicesCount = $svcList.Count
    } catch {
        $servicesSection.status = 'partial'
        Add-CollectionError -Section 'services' -Item 'Win32_Service' -Code 'SERVICES_QUERY_FAILED' -Message $_.Exception.Message
    }
}

# ---------------------------------------------------------------------------
# 12. Module Section: WinRM Remoting Hardening (win_winrm_remoting_hardening)
#     Local configuration inspection ONLY — zero network/WinRM connections,
#     zero private key reads (public certificate metadata only).
# ---------------------------------------------------------------------------
$winrmSection = [ordered]@{
    status                 = 'ok'
    service                = [ordered]@{
        present   = $false
        status    = 'Unknown'
        startMode = 'Unknown'
    }
    serviceConfig          = [ordered]@{
        collected         = $false
        allowUnencrypted  = $null
        allowRemoteAccess = $null
        ipv4Filter        = $null
        ipv6Filter        = $null
        auth              = [ordered]@{
            basic             = $null
            kerberos          = $null
            negotiate         = $null
            certificate       = $null
            credSsp           = $null
            cbtHardeningLevel = $null
        }
    }
    clientConfig           = [ordered]@{
        collected        = $false
        allowUnencrypted = $null
        trustedHosts     = $null
        auth             = [ordered]@{
            basic       = $null
            digest      = $null
            kerberos    = $null
            negotiate   = $null
            certificate = $null
            credSsp     = $null
        }
    }
    policyRegistry         = [ordered]@{
        service = [ordered]@{
            allowAutoConfig         = $null
            allowUnencryptedTraffic = $null
            allowBasic              = $null
            allowCredSsp            = $null
            ipv4Filter              = $null
            ipv6Filter              = $null
            disableRunAs            = $null
        }
        client  = [ordered]@{
            allowUnencryptedTraffic = $null
            allowBasic              = $null
            allowCredSsp            = $null
            allowDigest             = $null
            trustedHosts            = $null
        }
    }
    listenersCollected     = $false
    listenersTruncated     = $false
    listeners              = @()
    httpsCertificates      = @()
    firewallRulesCollected = $false
    firewallRules          = @()
}

function Convert-WsManBool {
    param([object]$Val)
    if ($null -eq $Val) { return $null }
    $s = ([string]$Val).Trim().ToLowerInvariant()
    if ($s -eq 'true' -or $s -eq '1') { return $true }
    if ($s -eq 'false' -or $s -eq '0') { return $false }
    return $null
}

if (-not (Test-BudgetExceeded)) {
    # WinRM service status (read-only CIM)
    try {
        $winrmSvc = Get-CimInstance -ClassName Win32_Service -Filter "Name='WinRM'" -ErrorAction Stop
        if ($null -ne $winrmSvc) {
            $winrmSection.service.present   = $true
            $winrmSection.service.status    = Sanitize-String -Value $winrmSvc.State -MaxLen 32
            $winrmSection.service.startMode = Sanitize-String -Value $winrmSvc.StartMode -MaxLen 32
        }
    } catch {
        $winrmSection.status = 'partial'
        Add-CollectionError -Section 'winrm' -Item 'Win32_Service:WinRM' -Code 'WINRM_SERVICE_QUERY_FAILED' -Message $_.Exception.Message
    }

    # WinRM Group Policy registry keys (read-only HKLM)
    $winrmPolSvc = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'
    $winrmPolCli = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client'

    $v = Get-RegistryValueSafe -Path $winrmPolSvc -Name 'AllowAutoConfig'
    if ($null -ne $v) { $winrmSection.policyRegistry.service.allowAutoConfig = [int]$v }
    $v = Get-RegistryValueSafe -Path $winrmPolSvc -Name 'AllowUnencryptedTraffic'
    if ($null -ne $v) { $winrmSection.policyRegistry.service.allowUnencryptedTraffic = [int]$v }
    $v = Get-RegistryValueSafe -Path $winrmPolSvc -Name 'AllowBasic'
    if ($null -ne $v) { $winrmSection.policyRegistry.service.allowBasic = [int]$v }
    $v = Get-RegistryValueSafe -Path $winrmPolSvc -Name 'AllowCredSSP'
    if ($null -ne $v) { $winrmSection.policyRegistry.service.allowCredSsp = [int]$v }
    $v = Get-RegistryValueSafe -Path $winrmPolSvc -Name 'IPv4Filter'
    if ($null -ne $v) { $winrmSection.policyRegistry.service.ipv4Filter = Sanitize-String -Value $v -MaxLen 160 }
    $v = Get-RegistryValueSafe -Path $winrmPolSvc -Name 'IPv6Filter'
    if ($null -ne $v) { $winrmSection.policyRegistry.service.ipv6Filter = Sanitize-String -Value $v -MaxLen 160 }
    $v = Get-RegistryValueSafe -Path $winrmPolSvc -Name 'DisableRunAs'
    if ($null -ne $v) { $winrmSection.policyRegistry.service.disableRunAs = [int]$v }

    $v = Get-RegistryValueSafe -Path $winrmPolCli -Name 'AllowUnencryptedTraffic'
    if ($null -ne $v) { $winrmSection.policyRegistry.client.allowUnencryptedTraffic = [int]$v }
    $v = Get-RegistryValueSafe -Path $winrmPolCli -Name 'AllowBasic'
    if ($null -ne $v) { $winrmSection.policyRegistry.client.allowBasic = [int]$v }
    $v = Get-RegistryValueSafe -Path $winrmPolCli -Name 'AllowCredSSP'
    if ($null -ne $v) { $winrmSection.policyRegistry.client.allowCredSsp = [int]$v }
    $v = Get-RegistryValueSafe -Path $winrmPolCli -Name 'AllowDigest'
    if ($null -ne $v) { $winrmSection.policyRegistry.client.allowDigest = [int]$v }
    $v = Get-RegistryValueSafe -Path $winrmPolCli -Name 'TrustedHostsList'
    if ($null -ne $v) { $winrmSection.policyRegistry.client.trustedHosts = Sanitize-String -Value $v -MaxLen 256 }

    # Local WSMan:\localhost read-only inspection (never modifies config or connects remotely)
    if (Test-Path -LiteralPath 'WSMan:\localhost') {
        try {
            $svcItems = @{}
            foreach ($entry in (Get-ChildItem -LiteralPath 'WSMan:\localhost\Service' -ErrorAction Stop)) {
                $svcItems[$entry.Name] = $entry.Value
            }
            $svcAuthItems = @{}
            foreach ($entry in (Get-ChildItem -LiteralPath 'WSMan:\localhost\Service\Auth' -ErrorAction Stop)) {
                $svcAuthItems[$entry.Name] = $entry.Value
            }
            $winrmSection.serviceConfig.collected              = $true
            $winrmSection.serviceConfig.allowUnencrypted       = Convert-WsManBool $svcItems['AllowUnencrypted']
            $winrmSection.serviceConfig.allowRemoteAccess      = Convert-WsManBool $svcItems['AllowRemoteAccess']
            $winrmSection.serviceConfig.ipv4Filter             = if ($svcItems.ContainsKey('IPv4Filter')) { Sanitize-String -Value $svcItems['IPv4Filter'] -MaxLen 160 } else { $null }
            $winrmSection.serviceConfig.ipv6Filter             = if ($svcItems.ContainsKey('IPv6Filter')) { Sanitize-String -Value $svcItems['IPv6Filter'] -MaxLen 160 } else { $null }
            $winrmSection.serviceConfig.auth.basic             = Convert-WsManBool $svcAuthItems['Basic']
            $winrmSection.serviceConfig.auth.kerberos          = Convert-WsManBool $svcAuthItems['Kerberos']
            $winrmSection.serviceConfig.auth.negotiate         = Convert-WsManBool $svcAuthItems['Negotiate']
            $winrmSection.serviceConfig.auth.certificate       = Convert-WsManBool $svcAuthItems['Certificate']
            $winrmSection.serviceConfig.auth.credSsp           = Convert-WsManBool $svcAuthItems['CredSSP']
            $winrmSection.serviceConfig.auth.cbtHardeningLevel = if ($svcAuthItems.ContainsKey('CbtHardeningLevel')) { Sanitize-String -Value $svcAuthItems['CbtHardeningLevel'] -MaxLen 32 } else { $null }
        } catch {
            $winrmSection.status = 'partial'
            Add-CollectionError -Section 'winrm' -Item 'WSMan:Service' -Code 'WSMAN_SERVICE_QUERY_FAILED' -Message $_.Exception.Message
        }

        try {
            $cliItems = @{}
            foreach ($entry in (Get-ChildItem -LiteralPath 'WSMan:\localhost\Client' -ErrorAction Stop)) {
                $cliItems[$entry.Name] = $entry.Value
            }
            $cliAuthItems = @{}
            foreach ($entry in (Get-ChildItem -LiteralPath 'WSMan:\localhost\Client\Auth' -ErrorAction Stop)) {
                $cliAuthItems[$entry.Name] = $entry.Value
            }
            $winrmSection.clientConfig.collected        = $true
            $winrmSection.clientConfig.allowUnencrypted = Convert-WsManBool $cliItems['AllowUnencrypted']
            $winrmSection.clientConfig.trustedHosts     = if ($cliItems.ContainsKey('TrustedHosts')) { Sanitize-String -Value $cliItems['TrustedHosts'] -MaxLen 256 } else { $null }
            $winrmSection.clientConfig.auth.basic       = Convert-WsManBool $cliAuthItems['Basic']
            $winrmSection.clientConfig.auth.digest      = Convert-WsManBool $cliAuthItems['Digest']
            $winrmSection.clientConfig.auth.kerberos    = Convert-WsManBool $cliAuthItems['Kerberos']
            $winrmSection.clientConfig.auth.negotiate   = Convert-WsManBool $cliAuthItems['Negotiate']
            $winrmSection.clientConfig.auth.certificate = Convert-WsManBool $cliAuthItems['Certificate']
            $winrmSection.clientConfig.auth.credSsp     = Convert-WsManBool $cliAuthItems['CredSSP']
        } catch {
            $winrmSection.status = 'partial'
            Add-CollectionError -Section 'winrm' -Item 'WSMan:Client' -Code 'WSMAN_CLIENT_QUERY_FAILED' -Message $_.Exception.Message
        }

        try {
            $rawListeners = @(Get-ChildItem -LiteralPath 'WSMan:\localhost\Listener' -ErrorAction Stop)
            if ($rawListeners.Count -gt 32) { $winrmSection.listenersTruncated = $true }
            $listenerList = New-Object System.Collections.Generic.List[object]
            $thumbSet = New-Object System.Collections.Generic.HashSet[string]

            foreach ($ln in ($rawListeners | Select-Object -First 32)) {
                $props = @{}
                $listeningOnIps = New-Object System.Collections.Generic.List[string]
                foreach ($child in (Get-ChildItem -LiteralPath $ln.PSPath -ErrorAction SilentlyContinue)) {
                    if ($child.Name -eq 'ListeningOn') {
                        $ipVal = Sanitize-String -Value $child.Value -MaxLen 64
                        if (-not [string]::IsNullOrWhiteSpace($ipVal) -and $listeningOnIps.Count -lt 16) {
                            $listeningOnIps.Add($ipVal) | Out-Null
                        }
                    } else {
                        $props[$child.Name] = $child.Value
                    }
                }
                $portParsed = $null
                if ($props.ContainsKey('Port')) {
                    $tmpPort = 0
                    if ([int]::TryParse([string]$props['Port'], [ref]$tmpPort)) { $portParsed = $tmpPort }
                }
                $thumb = if ($props.ContainsKey('CertificateThumbprint') -and -not [string]::IsNullOrWhiteSpace([string]$props['CertificateThumbprint'])) {
                    ([string]$props['CertificateThumbprint'] -replace '\s+', '').ToUpperInvariant()
                } else {
                    $null
                }
                $transportName = if ($props.ContainsKey('Transport')) { Sanitize-String -Value $props['Transport'] -MaxLen 24 } else { 'Unknown' }
                if ($transportName -ieq 'HTTPS' -and -not [string]::IsNullOrWhiteSpace($thumb)) {
                    $thumbSet.Add($thumb) | Out-Null
                }
                $listenerList.Add([ordered]@{
                    transport             = $transportName.ToUpperInvariant()
                    address               = if ($props.ContainsKey('Address')) { Sanitize-String -Value $props['Address'] -MaxLen 64 } else { '*' }
                    port                  = $portParsed
                    enabled               = Convert-WsManBool $props['Enabled']
                    hostname              = if ($props.ContainsKey('Hostname')) { Sanitize-String -Value $props['Hostname'] -MaxLen 128 } else { $null }
                    certificateThumbprint = $thumb
                    listeningOn           = @($listeningOnIps)
                    source                = if ($props.ContainsKey('Source')) { Sanitize-String -Value $props['Source'] -MaxLen 32 } else { 'WSMan' }
                }) | Out-Null
            }
            $winrmSection.listeners = @($listenerList)
            $winrmSection.listenersCollected = $true

            # Public certificate metadata ONLY for bound HTTPS thumbprints (NEVER reads private keys)
            $certList = New-Object System.Collections.Generic.List[object]
            foreach ($tp in ($thumbSet | Select-Object -First 16)) {
                try {
                    $certPath = "Cert:\LocalMachine\My\$tp"
                    if (Test-Path -LiteralPath $certPath) {
                        $cert = Get-Item -LiteralPath $certPath -ErrorAction Stop
                        $hasServerEku = $false
                        if ($null -ne $cert.EnhancedKeyUsageList) {
                            foreach ($eku in $cert.EnhancedKeyUsageList) {
                                if ($eku.ObjectId -eq '1.3.6.1.5.5.7.3.1') { $hasServerEku = $true; break }
                            }
                        }
                        $certList.Add([ordered]@{
                            thumbprint         = $tp
                            foundInStore       = $true
                            subject            = Sanitize-String -Value $cert.Subject -MaxLen 256
                            issuer             = Sanitize-String -Value $cert.Issuer -MaxLen 256
                            notBefore          = $cert.NotBefore.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                            notAfter           = $cert.NotAfter.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                            selfSigned         = ([string]$cert.Subject -eq [string]$cert.Issuer)
                            hasServerAuthEku   = $hasServerEku
                            signatureAlgorithm = if ($null -ne $cert.SignatureAlgorithm) { Sanitize-String -Value $cert.SignatureAlgorithm.FriendlyName -MaxLen 64 } else { $null }
                        }) | Out-Null
                    } else {
                        $certList.Add([ordered]@{
                            thumbprint         = $tp
                            foundInStore       = $false
                            subject            = $null
                            issuer             = $null
                            notBefore          = $null
                            notAfter           = $null
                            selfSigned         = $null
                            hasServerAuthEku   = $null
                            signatureAlgorithm = $null
                        }) | Out-Null
                    }
                } catch {
                    Add-CollectionError -Section 'winrm' -Item "Cert:$tp" -Code 'CERT_METADATA_QUERY_FAILED' -Message $_.Exception.Message
                }
            }
            $winrmSection.httpsCertificates = @($certList)
        } catch {
            $winrmSection.status = 'partial'
            Add-CollectionError -Section 'winrm' -Item 'WSMan:Listener' -Code 'WSMAN_LISTENER_QUERY_FAILED' -Message $_.Exception.Message
        }
    } else {
        $winrmSection.status = 'partial'
        Add-CollectionError -Section 'winrm' -Item 'WSMan:\localhost' -Code 'WSMAN_PROVIDER_UNAVAILABLE' -Message 'Local WSMan provider is unavailable or requires elevated privileges.'
    }

    # Filter local Windows Firewall rules relevant to WinRM ports (5985, 5986, or listener ports)
    if ($firewallSection.netSecurityAvailable) {
        $winrmPorts = New-Object System.Collections.Generic.HashSet[string]
        $winrmPorts.Add('5985') | Out-Null
        $winrmPorts.Add('5986') | Out-Null
        foreach ($ln in $winrmSection.listeners) {
            if ($null -ne $ln.port) { $winrmPorts.Add([string]$ln.port) | Out-Null }
        }
        $wFwList = New-Object System.Collections.Generic.List[object]
        foreach ($r in $firewallSection.enabledInboundAllowRules) {
            $lp = [string]$r.localPort
            $matchesWinRm = ($r.displayName -match '(?i)WinRM|Windows Remote Management') -or ($lp -match '\b(5985|5986)\b')
            if (-not $matchesWinRm) {
                foreach ($p in $winrmPorts) {
                    if ($lp -eq $p) { $matchesWinRm = $true; break }
                }
            }
            if ($matchesWinRm -and $wFwList.Count -lt 40) {
                $wFwList.Add([ordered]@{
                    name              = $r.name
                    displayName       = $r.displayName
                    enabled           = $true
                    direction         = 'Inbound'
                    action            = 'Allow'
                    profile           = $r.profile
                    localPort         = $r.localPort
                    remoteAddress     = $r.remoteAddress
                    policyStoreSource = $r.policyStoreSource
                }) | Out-Null
            }
        }
        $winrmSection.firewallRules = @($wFwList)
        $winrmSection.firewallRulesCollected = $true
    }
}

# ---------------------------------------------------------------------------
# 13. Module Section: Remote Desktop Services & NLA (win_rdp_network_level_auth)
#     Local configuration inspection ONLY — NEVER initiates RDP connections.
# ---------------------------------------------------------------------------
$rdpSection = [ordered]@{
    status                 = 'ok'
    rdpFeatureSupported    = $true
    editionRdpSupportNote  = $null
    service                = [ordered]@{
        present            = $false
        status             = 'Unknown'
        startMode          = 'Unknown'
        umRdpServiceStatus = $null
    }
    terminalServerRegistry = [ordered]@{
        fDenyTSConnections    = $null
        fSingleSessionPerUser = $null
    }
    rdpTcpRegistry         = [ordered]@{
        userAuthentication = $null
        securityLayer      = $null
        minEncryptionLevel = $null
        portNumber         = $null
        fDisableClip       = $null
        fDisableCdm        = $null
    }
    groupPolicyRegistry    = [ordered]@{
        fDenyTSConnections     = $null
        userAuthentication     = $null
        securityLayer          = $null
        minEncryptionLevel     = $null
        fDisableClip           = $null
        fDisableCdm            = $null
        maxIdleTimeMs          = $null
        maxDisconnectionTimeMs = $null
    }
    firewallRulesCollected = $false
    firewallRules          = @()
}

if (-not (Test-BudgetExceeded)) {
    # Edition support metadata (Windows Home / CoreSingleLanguage / Nano Server lack incoming RDP Host)
    if ($hostInfo.editionId -match '^(Core|CoreSingleLanguage|CoreCountrySpecific|CoreN)$' -or $hostInfo.caption -match '(?i)Home|Nano Server') {
        $rdpSection.rdpFeatureSupported = $false
        $rdpSection.editionRdpSupportNote = 'Detected Windows edition does not include incoming Remote Desktop Host support.'
    }

    # TermService and UmRdpService status (read-only CIM)
    try {
        $termSvc = Get-CimInstance -ClassName Win32_Service -Filter "Name='TermService'" -ErrorAction Stop
        if ($null -ne $termSvc) {
            $rdpSection.service.present   = $true
            $rdpSection.service.status    = Sanitize-String -Value $termSvc.State -MaxLen 32
            $rdpSection.service.startMode = Sanitize-String -Value $termSvc.StartMode -MaxLen 32
        }
        $umSvc = Get-CimInstance -ClassName Win32_Service -Filter "Name='UmRdpService'" -ErrorAction SilentlyContinue
        if ($null -ne $umSvc) {
            $rdpSection.service.umRdpServiceStatus = Sanitize-String -Value $umSvc.State -MaxLen 32
        }
    } catch {
        $rdpSection.status = 'partial'
        Add-CollectionError -Section 'rdp' -Item 'Win32_Service:TermService' -Code 'RDP_SERVICE_QUERY_FAILED' -Message $_.Exception.Message
    }

    # Local Terminal Server & RDP-Tcp registry keys (read-only HKLM)
    $tsPath  = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    $tcpPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
    $gpPath  = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'

    $v = Get-RegistryValueSafe -Path $tsPath -Name 'fDenyTSConnections'
    if ($null -ne $v) { $rdpSection.terminalServerRegistry.fDenyTSConnections = [int]$v }
    $v = Get-RegistryValueSafe -Path $tsPath -Name 'fSingleSessionPerUser'
    if ($null -ne $v) { $rdpSection.terminalServerRegistry.fSingleSessionPerUser = [int]$v }

    $v = Get-RegistryValueSafe -Path $tcpPath -Name 'UserAuthentication'
    if ($null -ne $v) { $rdpSection.rdpTcpRegistry.userAuthentication = [int]$v }
    $v = Get-RegistryValueSafe -Path $tcpPath -Name 'SecurityLayer'
    if ($null -ne $v) { $rdpSection.rdpTcpRegistry.securityLayer = [int]$v }
    $v = Get-RegistryValueSafe -Path $tcpPath -Name 'MinEncryptionLevel'
    if ($null -ne $v) { $rdpSection.rdpTcpRegistry.minEncryptionLevel = [int]$v }
    $v = Get-RegistryValueSafe -Path $tcpPath -Name 'PortNumber'
    if ($null -ne $v) { $rdpSection.rdpTcpRegistry.portNumber = [int]$v }
    $v = Get-RegistryValueSafe -Path $tcpPath -Name 'fDisableClip'
    if ($null -ne $v) { $rdpSection.rdpTcpRegistry.fDisableClip = [int]$v }
    $v = Get-RegistryValueSafe -Path $tcpPath -Name 'fDisableCdm'
    if ($null -ne $v) { $rdpSection.rdpTcpRegistry.fDisableCdm = [int]$v }

    # Group Policy Terminal Services registry keys (read-only HKLM)
    $v = Get-RegistryValueSafe -Path $gpPath -Name 'fDenyTSConnections'
    if ($null -ne $v) { $rdpSection.groupPolicyRegistry.fDenyTSConnections = [int]$v }
    $v = Get-RegistryValueSafe -Path $gpPath -Name 'UserAuthentication'
    if ($null -ne $v) { $rdpSection.groupPolicyRegistry.userAuthentication = [int]$v }
    $v = Get-RegistryValueSafe -Path $gpPath -Name 'SecurityLayer'
    if ($null -ne $v) { $rdpSection.groupPolicyRegistry.securityLayer = [int]$v }
    $v = Get-RegistryValueSafe -Path $gpPath -Name 'MinEncryptionLevel'
    if ($null -ne $v) { $rdpSection.groupPolicyRegistry.minEncryptionLevel = [int]$v }
    $v = Get-RegistryValueSafe -Path $gpPath -Name 'fDisableClip'
    if ($null -ne $v) { $rdpSection.groupPolicyRegistry.fDisableClip = [int]$v }
    $v = Get-RegistryValueSafe -Path $gpPath -Name 'fDisableCdm'
    if ($null -ne $v) { $rdpSection.groupPolicyRegistry.fDisableCdm = [int]$v }
    $v = Get-RegistryValueSafe -Path $gpPath -Name 'MaxIdleTime'
    if ($null -ne $v) { $rdpSection.groupPolicyRegistry.maxIdleTimeMs = [int]$v }
    $v = Get-RegistryValueSafe -Path $gpPath -Name 'MaxDisconnectionTime'
    if ($null -ne $v) { $rdpSection.groupPolicyRegistry.maxDisconnectionTimeMs = [int]$v }

    # Filter local Windows Firewall rules relevant to RDP port (default 3389)
    if ($firewallSection.netSecurityAvailable) {
        $rdpPortStr = if ($null -ne $rdpSection.rdpTcpRegistry.portNumber) { [string]$rdpSection.rdpTcpRegistry.portNumber } else { '3389' }
        $rFwList = New-Object System.Collections.Generic.List[object]
        foreach ($r in $firewallSection.enabledInboundAllowRules) {
            $lp = [string]$r.localPort
            $matchesRdp = ($r.displayName -match '(?i)Remote Desktop|RDP') -or ($lp -eq $rdpPortStr) -or ($lp -match '\b3389\b')
            if ($matchesRdp -and $rFwList.Count -lt 40) {
                $ra = [string]$r.remoteAddress
                $ipVer = if ($ra -match ':') { 'IPv6' } elseif ($ra -match '\.') { 'IPv4' } else { 'IPv4/IPv6' }
                $rFwList.Add([ordered]@{
                    name              = $r.name
                    displayName       = $r.displayName
                    enabled           = $true
                    direction         = 'Inbound'
                    action            = 'Allow'
                    profile           = $r.profile
                    protocol          = $r.protocol
                    localPort         = $r.localPort
                    remoteAddress     = $r.remoteAddress
                    ipVersion         = $ipVer
                    policyStoreSource = $r.policyStoreSource
                }) | Out-Null
            }
        }
        $rdpSection.firewallRules = @($rFwList)
        $rdpSection.firewallRulesCollected = $true
    }
}

# ---------------------------------------------------------------------------
# 14. Assemble & Serialize Bounded UTF-8 JSON Bundle
# ---------------------------------------------------------------------------
$stopwatch.Stop()

$bundle = [ordered]@{
    schemaId         = $SCHEMA_ID
    schemaVersion    = $SCHEMA_VERSION
    collector        = [ordered]@{
        name       = $COLLECTOR_NAME
        version    = $COLLECTOR_VERSION
        readOnly   = $true
        durationMs = [int]$stopwatch.ElapsedMilliseconds
    }
    collectedAt      = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    host             = $hostInfo
    collectionErrors = @($collectionErrors)
    modules          = [ordered]@{
        patch      = $patchSection
        accounts   = $accountsSection
        defender   = $defenderSection
        firewall   = $firewallSection
        bitlocker  = $bitlockerSection
        smb        = $smbSection
        audit      = $auditSection
        powershell = $psSection
        lsa        = $lsaSection
        services   = $servicesSection
        winrm      = $winrmSection
        rdp        = $rdpSection
    }
}

$json = $bundle | ConvertTo-Json -Depth 10
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$byteCount = $utf8NoBom.GetByteCount($json)

if ($byteCount -gt $MAX_BUNDLE_BYTES) {
    # Bounded fallback: compact JSON to stay safely below 512 KB ingestion cap
    $json = $bundle | ConvertTo-Json -Depth 10 -Compress
    $byteCount = $utf8NoBom.GetByteCount($json)
    if ($byteCount -gt $MAX_BUNDLE_BYTES) {
        throw "Serialized Windows evidence bundle ($byteCount bytes) exceeds safe ceiling of $MAX_BUNDLE_BYTES bytes."
    }
}

# Refuse writing through a reparse point / symlink at destination
if (Test-Path -LiteralPath $OutputPath) {
    $existing = Get-Item -LiteralPath $OutputPath -Force
    if (($existing.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing to write to reparse point / symlink destination: $OutputPath"
    }
}

[System.IO.File]::WriteAllText($OutputPath, $json, $utf8NoBom)
Write-Output ("SoVaEye Windows offline evidence bundle written to $OutputPath ($byteCount bytes, errors=$($collectionErrors.Count)).")
