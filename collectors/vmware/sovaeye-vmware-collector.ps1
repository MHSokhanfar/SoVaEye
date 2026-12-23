<#
.SYNOPSIS
    SoVaEye Read-Only VMware & Virtualization Offline Evidence Collector (v1.1.0)
.DESCRIPTION
    Collects strictly read-only, bounded VMware vCenter Server and ESXi host security
    posture metadata into a JSON offline evidence bundle matching schema
    `sovaeye.vmware.offline_bundle` (v1.0.0 — backward-compatible with Stage 8F.1)
    covering all 6 VMware & Virtualization modules:
      1. vmware_esxi_lockdown_shell       (modules.esxiHostAccess)
      2. vmware_esxi_vib_secure_boot      (modules.esxiIntegrity)
      3. vmware_vcenter_rbac_sso          (modules.vcenterRbacSso)
      4. vmware_vswitch_network_isolation (modules.vswitchPolicies)
      5. vmware_tls_certificate_posture   (modules.tlsCertificates)
      6. vmware_syslog_ntp_patch_baseline (modules.syslogNtpPatch)

    STRICT READ-ONLY & SECURITY GUARANTEES:
    - Run externally by an authorized operator using an existing read-only PowerCLI
      connection (Connect-VIServer is NOT invoked with hardcoded credentials and SoVaEye
      NEVER executes this script on the backend server).
    - Uses ONLY read-only Get-* / view inspection commands.
    - ZERO configuration modification, remediation, ESXi service changes, account/role
      changes, VM power operations, snapshot operations, VIB installation, or network
      reconfiguration.
    - NEVER collects vCenter passwords, ESXi passwords, session tokens, API tokens,
      private keys, PFX files, or unnecessary personal information.
    - Explicitly declares single-host vs vCenter inventory scope and never claims
      complete vCenter coverage from a single ESXi host snapshot.
    - Records null and explicit unsupportedAreas rather than fabricating missing fields
      (such as SIEM delivery verification, physical switch ACLs, or unavailable TPM
      attestation / VIB signature checks).
    - Enforces bounded host count, record limits, runtime budget, and <= 512 KB output cap.

.PARAMETER OutputPath
    Destination path for the generated JSON bundle (default: .\sovaeye-vmware-evidence.json).
.PARAMETER MaxHosts
    Maximum number of ESXi hosts to collect (default: 25, range: 1-100).
.PARAMETER MaxRecordsPerCategory
    Maximum number of roles/permissions/firewall/VIB/portgroup records per category (default: 200, range: 10-500).
.PARAMETER MaxRuntimeSeconds
    Maximum collector execution budget in seconds (default: 120, range: 15-300).
.PARAMETER MaxOutputBytes
    Target maximum JSON byte size (default: 491520 / 480 KB, strictly <= 524288 / 512 KB).
#>
[CmdletBinding()]
param(
    [string]$OutputPath = ".\sovaeye-vmware-evidence.json",
    [ValidateRange(1, 100)]
    [int]$MaxHosts = 25,
    [ValidateRange(10, 500)]
    [int]$MaxRecordsPerCategory = 200,
    [ValidateRange(15, 300)]
    [int]$MaxRuntimeSeconds = 120,
    [ValidateRange(32768, 524288)]
    [int]$MaxOutputBytes = 491520
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$COLLECTOR_NAME = 'sovaeye-vmware-collector.ps1'
$COLLECTOR_VERSION = '1.1.0'
$SCHEMA_ID = 'sovaeye.vmware.offline_bundle'
$SCHEMA_VERSION = '1.0.0'

$stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
$collectionErrors = New-Object System.Collections.ArrayList
$truncatedSections = New-Object System.Collections.ArrayList
$unsupportedAreas = New-Object System.Collections.ArrayList

function Add-CollectionError {
    param(
        [string]$Section,
        [string]$Item,
        [string]$Code,
        [string]$Message
    )
    $clean = ($Message -replace "`r|`n", ' ')
    if ($clean.Length -gt 280) { $clean = $clean.Substring(0, 280) }
    $null = $collectionErrors.Add([ordered]@{
        section = $Section
        item    = $Item
        code    = $Code
        message = $clean
    })
}

function Test-RuntimeExceeded {
    return ($stopwatch.Elapsed.TotalSeconds -ge $MaxRuntimeSeconds)
}

function Remove-SensitivePatterns {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    $out = $Text
    $out = [regex]::Replace($out, '-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----', '[REDACTED]')
    $out = [regex]::Replace($out, '\b(?:https?|ssh|ftp|sftp|ldaps?)://[^/\s:@]+:[^/\s@]+@', '[REDACTED_URL_CREDS]@', 'IgnoreCase')
    $out = [regex]::Replace($out, '\b(?:Bearer|Basic)\s+[A-Za-z0-9\-._~+/=]{12,}', '[REDACTED_TOKEN]', 'IgnoreCase')
    $out = [regex]::Replace($out, '\bvmware-api-session-id\s*[:=]\s*[^\s"'',;]+', 'vmware-api-session-id=[REDACTED]', 'IgnoreCase')
    return $out
}

# 1. Verify an existing read-only PowerCLI VIServer connection is already established
$viConn = $null
try {
    if ($null -ne $global:DefaultVIServer) {
        $viConn = $global:DefaultVIServer
    }
} catch {
    $viConn = $null
}

if ($null -eq $viConn -or -not $viConn.IsConnected) {
    throw "No active read-only PowerCLI VIServer session found. Connect first using Connect-VIServer with a Read-Only account before running this offline collector."
}

$isVcenter = ($viConn.ProductLine -eq 'vpx')
$vcenterObj = [ordered]@{
    present                 = $isVcenter
    instanceId              = if ($isVcenter -and $viConn.InstanceUuid) { [string]$viConn.InstanceUuid } else { $null }
    hostname                = if ($isVcenter) { [string]$viConn.Name } else { $null }
    productName             = if ($isVcenter) { 'VMware vCenter Server' } else { 'Standalone ESXi Host' }
    version                 = if ($isVcenter) { [string]$viConn.Version } else { $null }
    build                   = if ($isVcenter) { [string]$viConn.Build } else { $null }
    apiVersion              = if ($isVcenter -and $viConn.ExtensionData -and $viConn.ExtensionData.Content -and $viConn.ExtensionData.Content.About) { [string]$viConn.ExtensionData.Content.About.ApiVersion } else { $null }
    applianceOsVersion      = $null
    ssoDomain               = $null
    vcenterManagedHostCount = $null
    deploymentType          = if ($isVcenter) { 'vcenter_appliance' } else { 'standalone_esxi' }
    services                = @()
    loggingAudit            = $null
}

# 2. Collect bounded ESXi host inventory metadata (read-only Get-VMHost)
$allHosts = @()
try {
    $allHosts = @(Get-VMHost -Server $viConn -ErrorAction Stop)
} catch {
    Add-CollectionError -Section 'esxiHosts' -Item 'Get-VMHost' -Code 'HOST_QUERY_FAILED' -Message $_.Exception.Message
}

$totalHostsInInventory = $allHosts.Count
if ($isVcenter) {
    $vcenterObj.vcenterManagedHostCount = $totalHostsInInventory
}

$boundedHosts = @($allHosts | Select-Object -First $MaxHosts)
$hostsTruncated = ($totalHostsInInventory -gt $MaxHosts)
if ($hostsTruncated) {
    $null = $truncatedSections.Add('esxiHosts')
    $null = $truncatedSections.Add('esxiHostAccess')
    $null = $truncatedSections.Add('esxiIntegrity')
    $null = $truncatedSections.Add('vswitchPolicies')
    $null = $truncatedSections.Add('syslogNtpPatch')
}

$esxiHostsMeta = New-Object System.Collections.ArrayList
$esxiAccessRecords = New-Object System.Collections.ArrayList
$esxiIntegrityRecords = New-Object System.Collections.ArrayList
$vswitchHostRecords = New-Object System.Collections.ArrayList
$syslogNtpHostRecords = New-Object System.Collections.ArrayList
$tlsEndpoints = New-Object System.Collections.ArrayList
$certificates = New-Object System.Collections.ArrayList
$switchesTruncated = $false
$portGroupsTruncated = $false

foreach ($vmHost in $boundedHosts) {
    if (Test-RuntimeExceeded) {
        $null = $truncatedSections.Add('esxiHostAccess')
        $null = $truncatedSections.Add('esxiIntegrity')
        $null = $truncatedSections.Add('vswitchPolicies')
        $null = $truncatedSections.Add('syslogNtpPatch')
        Add-CollectionError -Section 'general' -Item $vmHost.Name -Code 'RUNTIME_LIMIT_REACHED' -Message 'Collector runtime budget reached before all hosts were inspected.'
        break
    }

    $hostName = [string]$vmHost.Name
    $hostId = if ($vmHost.Id) { [string]$vmHost.Id } else { $hostName }
    $clusterName = $null
    $dcName = $null
    try {
        if ($vmHost.Parent -and $vmHost.Parent.GetType().Name -match 'Cluster') {
            $clusterName = [string]$vmHost.Parent.Name
        }
    } catch {}
    try {
        $dc = Get-Datacenter -VMHost $vmHost -Server $viConn -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -ne $dc) { $dcName = [string]$dc.Name }
    } catch {}

    $null = $esxiHostsMeta.Add([ordered]@{
        hostId                  = $hostId
        hostname                = $hostName
        productName             = 'VMware ESXi'
        version                 = [string]$vmHost.Version
        build                   = [string]$vmHost.Build
        clusterName             = $clusterName
        datacenterName          = $dcName
        managedByVcenter        = $isVcenter
        reportedVcenterHostname = if ($isVcenter) { [string]$viConn.Name } else { $null }
        connectionState         = [string]$vmHost.ConnectionState
        powerState              = [string]$vmHost.PowerState
        inMaintenanceMode       = ($vmHost.ConnectionState -eq 'Maintenance')
    })

    # 2A. Read-only Lockdown Mode, Services, Timeouts, and Firewall rules (Stage 8F.1)
    $lockdownMode = $null
    $exceptionUsers = $null
    try {
        $accessMgrRef = $vmHost.ExtensionData.ConfigManager.HostAccessManager
        if ($null -ne $accessMgrRef) {
            $accessMgr = Get-View -Id $accessMgrRef -Server $viConn -ErrorAction Stop
            $lockdownMode = [string]$accessMgr.LockdownMode
            $exceptionUsers = @($accessMgr.QueryLockdownExceptions() | Select-Object -First 50)
        }
    } catch {
        Add-CollectionError -Section 'esxiHostAccess' -Item "$hostName/HostAccessManager" -Code 'LOCKDOWN_QUERY_FAILED' -Message $_.Exception.Message
    }

    $servicesOut = New-Object System.Collections.ArrayList
    $sshRunning = $null
    $sshPolicy = 'unknown'
    $shellRunning = $null
    $shellPolicy = 'unknown'
    $dcuiRunning = $null
    $ntpRunning = $null
    $ntpPolicy = 'unknown'
    $syslogSvcRunning = $null
    $syslogSvcPolicy = 'unknown'
    try {
        $svcs = @(Get-VMHostService -VMHost $vmHost -Server $viConn -ErrorAction Stop | Select-Object -First 80)
        foreach ($s in $svcs) {
            $null = $servicesOut.Add([ordered]@{
                key     = [string]$s.Key
                label   = [string]$s.Label
                running = [bool]$s.Running
                policy  = [string]$s.Policy
            })
            if ($s.Key -eq 'TSM-SSH') { $sshRunning = [bool]$s.Running; $sshPolicy = [string]$s.Policy }
            elseif ($s.Key -eq 'TSM') { $shellRunning = [bool]$s.Running; $shellPolicy = [string]$s.Policy }
            elseif ($s.Key -eq 'DCUI') { $dcuiRunning = [bool]$s.Running }
            elseif ($s.Key -eq 'ntpd') { $ntpRunning = [bool]$s.Running; $ntpPolicy = [string]$s.Policy }
            elseif ($s.Key -eq 'vmsyslogd') { $syslogSvcRunning = [bool]$s.Running; $syslogSvcPolicy = [string]$s.Policy }
        }
    } catch {
        Add-CollectionError -Section 'esxiHostAccess' -Item "$hostName/Services" -Code 'SERVICE_QUERY_FAILED' -Message $_.Exception.Message
    }

    $shellTimeout = $null
    $shellInteractiveTimeout = $null
    $dcuiTimeout = $null
    $disabledProtocols = $null
    $syslogLogHost = $null
    $syslogLogDir = $null
    $execInstalledOnly = $null
    try {
        $advNames = @(
            'UserVars.ESXiShellTimeOut',
            'UserVars.ESXiShellInteractiveTimeOut',
            'UserVars.DcuiTimeOut',
            'UserVars.ESXiVPsDisabledProtocols',
            'Syslog.global.logHost',
            'Syslog.global.logDir',
            'VMkernel.Boot.execInstalledOnly'
        )
        $advSettings = @(Get-AdvancedSetting -Entity $vmHost -Name $advNames -Server $viConn -ErrorAction Stop)
        foreach ($a in $advSettings) {
            switch ($a.Name) {
                'UserVars.ESXiShellTimeOut'            { $shellTimeout = [int]$a.Value }
                'UserVars.ESXiShellInteractiveTimeOut' { $shellInteractiveTimeout = [int]$a.Value }
                'UserVars.DcuiTimeOut'                 { $dcuiTimeout = [int]$a.Value }
                'UserVars.ESXiVPsDisabledProtocols'    { $disabledProtocols = [string]$a.Value }
                'Syslog.global.logHost'                { $syslogLogHost = [string]$a.Value }
                'Syslog.global.logDir'                 { $syslogLogDir = [string]$a.Value }
                'VMkernel.Boot.execInstalledOnly'      { $execInstalledOnly = [bool]$a.Value }
            }
        }
    } catch {
        Add-CollectionError -Section 'esxiHostAccess' -Item "$hostName/AdvancedSettings" -Code 'ADV_SETTING_QUERY_FAILED' -Message $_.Exception.Message
    }

    $syslogConfigured = if ($null -ne $syslogLogHost) { -not [string]::IsNullOrWhiteSpace($syslogLogHost) } else { $null }

    $fwRulesOut = New-Object System.Collections.ArrayList
    try {
        $fwEx = @(Get-VMHostFirewallException -VMHost $vmHost -Server $viConn -ErrorAction Stop | Select-Object -First $MaxRecordsPerCategory)
        foreach ($fw in $fwEx) {
            $allowedAll = $null
            $subnets = @()
            try {
                if ($fw.ExtensionData -and $fw.ExtensionData.AllowedHosts) {
                    $allowedAll = [bool]$fw.ExtensionData.AllowedHosts.AllIp
                    if ($fw.ExtensionData.AllowedHosts.IpNetwork) {
                        $subnets = @($fw.ExtensionData.AllowedHosts.IpNetwork | Select-Object -First 20 | ForEach-Object { "$($_.Network)/$($_.PrefixLength)" })
                    }
                }
            } catch {}
            $null = $fwRulesOut.Add([ordered]@{
                id               = if ($fw.ExtensionData -and $fw.ExtensionData.Key) { [string]$fw.ExtensionData.Key } else { [string]$fw.Name }
                label            = [string]$fw.Name
                enabled          = [bool]$fw.Enabled
                allowedAllIps    = $allowedAll
                allowedIpSubnets = $subnets
                direction        = if ($fw.IncomingPorts) { 'inbound' } else { 'outbound' }
            })
        }
    } catch {
        Add-CollectionError -Section 'esxiHostAccess' -Item "$hostName/Firewall" -Code 'FIREWALL_QUERY_FAILED' -Message $_.Exception.Message
    }

    # 2B. Read-only ESXi Integrity: Secure Boot, TPM 2.0, VIB Acceptance Level & Image Profile (Stage 8F.2)
    $secureBoot = $null
    $tpmPresent = $null
    $tpmVersion = $null
    $tpmStatus = $null
    $tpmVerified = $null
    $vibAcceptanceLevel = $null
    $imageProfileObj = $null
    try {
        if ($vmHost.ExtensionData.Runtime) {
            if ($null -ne $vmHost.ExtensionData.Runtime.TpmPcrValues) {
                $tpmPresent = ($vmHost.ExtensionData.Runtime.TpmPcrValues.Count -gt 0)
            }
            if ($vmHost.ExtensionData.Runtime.CryptoState) {
                # CryptoState does not fabricate attestation status; leave $tpmStatus null unless attestation view returns it
            }
        }
    } catch {}

    try {
        $imgMgrRef = $vmHost.ExtensionData.ConfigManager.ImageConfigManager
        if ($null -ne $imgMgrRef) {
            $imgMgr = Get-View -Id $imgMgrRef -Server $viConn -ErrorAction Stop
            $vibAcceptanceLevel = [string]$imgMgr.HostImageConfigGetAcceptance()
            $prof = $imgMgr.HostImageConfigGetProfile()
            if ($null -ne $prof) {
                $imageProfileObj = [ordered]@{
                    name            = [string]$prof.Name
                    vendor          = [string]$prof.Vendor
                    acceptanceLevel = $vibAcceptanceLevel
                    creationTime    = $null
                    depotSource     = $null
                }
            }
        }
    } catch {
        Add-CollectionError -Section 'esxiIntegrity' -Item "$hostName/ImageConfigManager" -Code 'IMAGE_CONFIG_QUERY_FAILED' -Message $_.Exception.Message
    }

    $null = $esxiAccessRecords.Add([ordered]@{
        hostId                             = $hostId
        hostname                           = $hostName
        managedByVcenter                   = $isVcenter
        lockdownMode                       = $lockdownMode
        vcenterReportedLockdownMode        = $lockdownMode
        exceptionUsers                     = $exceptionUsers
        sshRunning                         = $sshRunning
        sshPolicy                          = $sshPolicy
        esxiShellRunning                   = $shellRunning
        esxiShellPolicy                    = $shellPolicy
        dcuiRunning                        = $dcuiRunning
        esxiShellTimeOutSeconds            = $shellTimeout
        esxiShellInteractiveTimeOutSeconds = $shellInteractiveTimeout
        dcuiTimeOutSeconds                 = $dcuiTimeout
        services                           = @($servicesOut)
        firewallRules                      = @($fwRulesOut)
        hostPostureContext                 = [ordered]@{
            secureBootEnabled    = $secureBoot
            tpmPresent           = $tpmPresent
            tpmAttestationStatus = $tpmStatus
            vibAcceptanceLevel   = $vibAcceptanceLevel
            ntpRunning           = $ntpRunning
            syslogConfigured     = $syslogConfigured
        }
    })

    $null = $esxiIntegrityRecords.Add([ordered]@{
        hostId                            = $hostId
        hostname                          = $hostName
        managedByVcenter                  = $isVcenter
        bootType                          = $null
        secureBootSupported               = $null
        secureBootEnabled                 = $secureBoot
        secureBootEnforcedVerified        = $null
        tpmPresent                        = $tpmPresent
        tpmVersion                        = $tpmVersion
        tpmAttestationStatus              = $tpmStatus
        tpmAttestationVerified            = $tpmVerified
        tpmAttestationTimestamp           = $null
        tpmAttestationMessage             = $null
        vibAcceptanceLevel                = $vibAcceptanceLevel
        vcenterReportedVibAcceptanceLevel = $vibAcceptanceLevel
        execInstalledOnly                 = $execInstalledOnly
        vibInventoryCollected             = $false
        totalVibCount                     = $null
        vibsTruncated                     = $false
        signatureVerificationCollected    = $false
        vibs                              = $null
        imageProfile                      = $imageProfileObj
    })

    # 2C. Read-only Standard vSwitches, Port Groups, VMkernel NICs & Physical Uplinks (Stage 8F.2)
    $stdSwitchesOut = New-Object System.Collections.ArrayList
    $vmkOut = New-Object System.Collections.ArrayList
    $pnicOut = New-Object System.Collections.ArrayList

    try {
        $vSwitches = @(Get-VirtualSwitch -VMHost $vmHost -Standard -Server $viConn -ErrorAction Stop)
        if ($vSwitches.Count -gt 40) { $switchesTruncated = $true; $null = $truncatedSections.Add('vswitchPolicies') }
        foreach ($sw in ($vSwitches | Select-Object -First 40)) {
            $swSec = $null
            if ($sw.ExtensionData -and $sw.ExtensionData.Spec -and $sw.ExtensionData.Spec.Policy -and $sw.ExtensionData.Spec.Policy.Security) {
                $sec = $sw.ExtensionData.Spec.Policy.Security
                $swSec = [ordered]@{
                    allowPromiscuous = $sec.AllowPromiscuous
                    forgedTransmits  = $sec.ForgedTransmits
                    macChanges       = $sec.MacChanges
                }
            }
            $pgsOut = New-Object System.Collections.ArrayList
            try {
                $pgs = @(Get-VirtualPortGroup -VirtualSwitch $sw -Server $viConn -ErrorAction Stop)
                if ($pgs.Count -gt $MaxRecordsPerCategory) { $portGroupsTruncated = $true; $null = $truncatedSections.Add('vswitchPolicies') }
                foreach ($pg in ($pgs | Select-Object -First $MaxRecordsPerCategory)) {
                    $pgSec = if ($pg.ExtensionData -and $pg.ExtensionData.Spec -and $pg.ExtensionData.Spec.Policy) { $pg.ExtensionData.Spec.Policy.Security } else { $null }
                    $vlanVal = if ($null -ne $pg.VLanId) { [int]$pg.VLanId } else { $null }
                    $vlanTypeVal = if ($vlanVal -eq 4095) { 'trunk' } elseif ($vlanVal -eq 0) { 'none' } elseif ($null -ne $vlanVal) { 'access' } else { 'unknown' }
                    $null = $pgsOut.Add([ordered]@{
                        name                         = [string]$pg.Name
                        key                          = if ($pg.Key) { [string]$pg.Key } else { $null }
                        isUplinkPortGroup            = $false
                        vlanId                       = $vlanVal
                        vlanType                     = $vlanTypeVal
                        vlanTrunkRanges              = @()
                        trafficRole                  = 'unknown'
                        authorizedPromiscuousContext = $null
                        allowPromiscuous             = if ($null -ne $pgSec) { $pgSec.AllowPromiscuous } else { $null }
                        forgedTransmits              = if ($null -ne $pgSec) { $pgSec.ForgedTransmits } else { $null }
                        macChanges                   = if ($null -ne $pgSec) { $pgSec.MacChanges } else { $null }
                        inheritsSecurityPolicy       = ($null -eq $pgSec)
                        activeUplinks                = $null
                    })
                }
            } catch {
                Add-CollectionError -Section 'vswitchPolicies' -Item "$hostName/$($sw.Name)/PortGroups" -Code 'PORTGROUP_QUERY_FAILED' -Message $_.Exception.Message
            }

            $null = $stdSwitchesOut.Add([ordered]@{
                name           = [string]$sw.Name
                uplinks        = if ($sw.Nic) { @($sw.Nic | Select-Object -First 16 | ForEach-Object { [string]$_ }) } else { @() }
                securityPolicy = $swSec
                portGroups     = @($pgsOut)
            })
        }
    } catch {
        Add-CollectionError -Section 'vswitchPolicies' -Item "$hostName/StandardSwitches" -Code 'VSWITCH_QUERY_FAILED' -Message $_.Exception.Message
    }

    try {
        $vmks = @(Get-VMHostNetworkAdapter -VMHost $vmHost -VMKernel -Server $viConn -ErrorAction Stop | Select-Object -First 40)
        foreach ($vmk in $vmks) {
            $null = $vmkOut.Add([ordered]@{
                device                   = [string]$vmk.Name
                portGroupName            = if ($vmk.PortGroupName) { [string]$vmk.PortGroupName } else { $null }
                switchName               = $null
                switchType               = 'unknown'
                vlanId                   = $null
                managementTrafficEnabled = [bool]$vmk.ManagementTrafficEnabled
                vmotionEnabled           = [bool]$vmk.VMotionEnabled
                vsanEnabled              = [bool]$vmk.VsanTrafficEnabled
                faultToleranceEnabled    = [bool]$vmk.FaultToleranceLoggingEnabled
                storageTrafficEnabled    = $null
                provisioningEnabled      = $null
            })
        }
    } catch {
        Add-CollectionError -Section 'vswitchPolicies' -Item "$hostName/VMKernel" -Code 'VMKERNEL_QUERY_FAILED' -Message $_.Exception.Message
    }

    try {
        $pnics = @(Get-VMHostNetworkAdapter -VMHost $vmHost -Physical -Server $viConn -ErrorAction Stop | Select-Object -First 32)
        foreach ($pn in $pnics) {
            $null = $pnicOut.Add([ordered]@{
                device                 = [string]$pn.Name
                linkUp                 = ($pn.BitRatePerSec -gt 0)
                speedMb                = if ($pn.BitRatePerSec -gt 0) { [int]($pn.BitRatePerSec / 1000000) } else { 0 }
                cdpOrLldpVisible       = $null
                physicalSwitchObserved = $false
            })
        }
    } catch {
        Add-CollectionError -Section 'vswitchPolicies' -Item "$hostName/PhysicalNICs" -Code 'PNIC_QUERY_FAILED' -Message $_.Exception.Message
    }

    $null = $vswitchHostRecords.Add([ordered]@{
        hostId           = $hostId
        hostname         = $hostName
        standardSwitches = @($stdSwitchesOut)
        vmkernelNics     = @($vmkOut)
        physicalUplinks  = @($pnicOut)
    })

    # 2D. Read-only Syslog, NTP & Patch/Build Baseline (Stage 8F.2 — never fabricates sync/delivery verification)
    $ntpServersOut = $null
    try {
        $ntpServersOut = @(Get-VMHostNtpServer -VMHost $vmHost -Server $viConn -ErrorAction Stop | Select-Object -First 16 | ForEach-Object { [string]$_ })
    } catch {
        Add-CollectionError -Section 'syslogNtpPatch' -Item "$hostName/NtpServers" -Code 'NTP_QUERY_FAILED' -Message $_.Exception.Message
    }

    $localPersistent = $null
    if ($null -ne $syslogLogDir) {
        $localPersistent = (-not [string]::IsNullOrWhiteSpace($syslogLogDir)) -and (-not ($syslogLogDir -match '^\[\]\s*/scratch'))
    }

    $null = $syslogNtpHostRecords.Add([ordered]@{
        hostId                      = $hostId
        hostname                    = $hostName
        version                     = [string]$vmHost.Version
        build                       = [string]$vmHost.Build
        imageProfileName            = if ($null -ne $imageProfileObj) { $imageProfileObj.name } else { $null }
        syslogGlobalLogHost         = $syslogLogHost
        syslogTargets               = $null
        syslogLocalPersistentLogDir = $syslogLogDir
        syslogLocalPersistent       = $localPersistent
        syslogServiceRunning        = $syslogSvcRunning
        syslogServicePolicy         = $syslogSvcPolicy
        timeSyncProtocol            = if ($null -ne $ntpServersOut -and $ntpServersOut.Count -gt 0) { 'ntp' } else { 'unknown' }
        ntpServers                  = $ntpServersOut
        ntpServiceRunning           = $ntpRunning
        ntpServicePolicy            = $ntpPolicy
        timeSynchronized            = $null
        clockOffsetMs               = $null
        hostTimestampUtc            = $null
        patchHistoryCollected       = $false
        lastPatchedAt               = $null
        installedPatchCount         = $null
        vlcmManaged                 = $null
        vlcmComplianceStatus        = $null
        baselineName                = $null
        pendingSecurityUpdatesCount = $null
    })

    # 2E. Read-only ESXi TLS disabled protocols policy
    $disLower = if ($disabledProtocols) { $disabledProtocols.ToLowerInvariant() } else { '' }
    $null = $tlsEndpoints.Add([ordered]@{
        endpointId             = "esxi-tls-$hostName"
        targetType             = 'esxi_host'
        targetName             = $hostName
        tls10Enabled           = if ($null -ne $disabledProtocols) { -not ($disLower -match 'tlsv1\.0|tlsv1(,|$)') } else { $null }
        tls11Enabled           = if ($null -ne $disabledProtocols) { -not ($disLower -match 'tlsv1\.1') } else { $null }
        tls12Enabled           = if ($null -ne $disabledProtocols) { -not ($disLower -match 'tlsv1\.2') } else { $null }
        tls13Enabled           = $null
        weakCiphersEnabled     = $null
        enabledWeakCipherNames = @()
    })
}

# 3. Collect read-only vCenter RBAC Roles, Permissions & vDS Inventory (when connected to vCenter)
$rolesOut = New-Object System.Collections.ArrayList
$permsOut = New-Object System.Collections.ArrayList
$vdsOut = New-Object System.Collections.ArrayList
$rolesTruncated = $false
$permsTruncated = $false

if ($isVcenter -and -not (Test-RuntimeExceeded)) {
    try {
        $allRoles = @(Get-VIRole -Server $viConn -ErrorAction Stop)
        if ($allRoles.Count -gt $MaxRecordsPerCategory) {
            $rolesTruncated = $true
            $null = $truncatedSections.Add('vcenterRbacSso')
        }
        foreach ($r in ($allRoles | Select-Object -First $MaxRecordsPerCategory)) {
            $privs = @($r.PrivilegeList | Select-Object -First 300 | ForEach-Object { [string]$_ })
            $null = $rolesOut.Add([ordered]@{
                roleId         = [string]$r.Id
                name           = [string]$r.Name
                isSystem       = [bool]$r.IsSystem
                privileges     = $privs
                privilegeCount = $privs.Count
            })
        }
    } catch {
        Add-CollectionError -Section 'vcenterRbacSso' -Item 'Get-VIRole' -Code 'ROLE_QUERY_FAILED' -Message $_.Exception.Message
    }

    try {
        $allPerms = @(Get-VIPermission -Server $viConn -ErrorAction Stop)
        if ($allPerms.Count -gt $MaxRecordsPerCategory) {
            $permsTruncated = $true
            $null = $truncatedSections.Add('vcenterRbacSso')
        }
        foreach ($p in ($allPerms | Select-Object -First $MaxRecordsPerCategory)) {
            $entityType = 'Unknown'
            if ($p.EntityId -match 'Folder-group-d1') { $entityType = 'RootFolder' }
            elseif ($p.Entity -and $p.Entity.GetType().Name -match 'Datacenter') { $entityType = 'Datacenter' }
            elseif ($p.Entity -and $p.Entity.GetType().Name -match 'Cluster') { $entityType = 'Cluster' }
            elseif ($p.Entity -and $p.Entity.GetType().Name -match 'VMHost') { $entityType = 'Host' }
            elseif ($p.Entity -and $p.Entity.GetType().Name -match 'Folder') { $entityType = 'Folder' }
            elseif ($p.Entity -and $p.Entity.GetType().Name -match 'VirtualMachine') { $entityType = 'VM' }

            $null = $permsOut.Add([ordered]@{
                principal           = [string]$p.Principal
                isGroup             = [bool]$p.IsGroup
                roleId              = $null
                roleName            = [string]$p.Role
                entityId            = [string]$p.EntityId
                entityName          = if ($p.Entity) { [string]$p.Entity.Name } else { [string]$p.EntityId }
                entityType          = $entityType
                propagate           = [bool]$p.Propagate
                principalDisabled   = $null
                principalOrphaned   = $null
                lastActivityDaysAgo = $null
            })
        }
    } catch {
        Add-CollectionError -Section 'vcenterRbacSso' -Item 'Get-VIPermission' -Code 'PERMISSION_QUERY_FAILED' -Message $_.Exception.Message
    }

    # Read-only vSphere Distributed Switches (vDS) if VDS cmdlets are available
    if (Get-Command -Name Get-VDSwitch -ErrorAction SilentlyContinue) {
        try {
            $allVds = @(Get-VDSwitch -Server $viConn -ErrorAction Stop)
            if ($allVds.Count -gt 30) { $switchesTruncated = $true; $null = $truncatedSections.Add('vswitchPolicies') }
            foreach ($vds in ($allVds | Select-Object -First 30)) {
                $vdsPgsOut = New-Object System.Collections.ArrayList
                try {
                    $vdsPgs = @(Get-VDPortgroup -VDSwitch $vds -Server $viConn -ErrorAction Stop)
                    if ($vdsPgs.Count -gt $MaxRecordsPerCategory) { $portGroupsTruncated = $true; $null = $truncatedSections.Add('vswitchPolicies') }
                    foreach ($pg in ($vdsPgs | Select-Object -First $MaxRecordsPerCategory)) {
                        $secPol = $null
                        $overrideSec = $null
                        try {
                            $cfg = $pg.ExtensionData.Config
                            if ($cfg -and $cfg.DefaultPortConfig -and $cfg.DefaultPortConfig.SecurityPolicy) {
                                $secPol = $cfg.DefaultPortConfig.SecurityPolicy
                            }
                            if ($cfg -and $cfg.Policy) {
                                $overrideSec = [bool]$cfg.Policy.SecurityPolicyOverrideAllowed
                            }
                        } catch {}
                        $null = $vdsPgsOut.Add([ordered]@{
                            name                          = [string]$pg.Name
                            key                           = [string]$pg.Key
                            isUplinkPortGroup             = [bool]$pg.IsUplink
                            vlanId                        = if ($pg.VlanConfiguration -and $pg.VlanConfiguration.VlanId) { [int]$pg.VlanConfiguration.VlanId } else { $null }
                            vlanType                      = if ($pg.VlanConfiguration) { [string]$pg.VlanConfiguration.VlanType } else { 'unknown' }
                            vlanTrunkRanges               = @()
                            trafficRole                   = 'unknown'
                            authorizedPromiscuousContext  = $null
                            allowPromiscuous              = if ($secPol -and $secPol.AllowPromiscuous) { [bool]$secPol.AllowPromiscuous.Value } else { $null }
                            forgedTransmits               = if ($secPol -and $secPol.ForgedTransmits) { [bool]$secPol.ForgedTransmits.Value } else { $null }
                            macChanges                    = if ($secPol -and $secPol.MacChanges) { [bool]$secPol.MacChanges.Value } else { $null }
                            inheritsSecurityPolicy        = $false
                            overrideSecurityPolicyAllowed = $overrideSec
                            activeUplinks                 = $null
                        })
                    }
                } catch {
                    Add-CollectionError -Section 'vswitchPolicies' -Item "vDS:$($vds.Name)/PortGroups" -Code 'VDS_PG_QUERY_FAILED' -Message $_.Exception.Message
                }

                $null = $vdsOut.Add([ordered]@{
                    vdsId              = [string]$vds.Id
                    name               = [string]$vds.Name
                    version            = [string]$vds.Version
                    uplinkCount        = [int]$vds.NumUplinkPorts
                    connectedHostNames = @()
                    portGroups         = @($vdsPgsOut)
                })
            }
        } catch {
            Add-CollectionError -Section 'vswitchPolicies' -Item 'Get-VDSwitch' -Code 'VDS_QUERY_FAILED' -Message $_.Exception.Message
        }
    } else {
        $null = $unsupportedAreas.Add('vds_cmdlets_unavailable_in_powercli_session')
    }

    # Explicit disclosure of areas requiring additional read-only telemetry outside standard PowerCLI session
    $null = $unsupportedAreas.Add('vcenter_vami_appliance_rest_if_not_authenticated')
    $null = $unsupportedAreas.Add('vcenter_sso_admin_policy_if_sso_module_unavailable')
    $null = $unsupportedAreas.Add('vcenter_public_certificate_stores_if_cis_api_unavailable')
    $null = $unsupportedAreas.Add('physical_switch_vlan_and_acl_verification_outside_vsphere')
    $null = $unsupportedAreas.Add('remote_syslog_siem_delivery_verification_outside_vsphere')
    $null = $unsupportedAreas.Add('esxi_vib_signature_and_tpm_attestation_require_esxcli_or_attestation_api')
    $null = $unsupportedAreas.Add('ntp_peer_sync_offset_and_vlcm_patch_history_require_esxcli_or_vlcm_api')
} else {
    $null = $unsupportedAreas.Add('vcenter_sso_and_rbac_unavailable_on_standalone_host')
    $null = $unsupportedAreas.Add('vcenter_certificates_unavailable_on_standalone_host')
    $null = $unsupportedAreas.Add('vds_unavailable_on_standalone_host')
    $null = $unsupportedAreas.Add('physical_switch_vlan_and_acl_verification_outside_vsphere')
    $null = $unsupportedAreas.Add('remote_syslog_siem_delivery_verification_outside_vsphere')
    $null = $unsupportedAreas.Add('esxi_vib_signature_and_tpm_attestation_require_esxcli_or_attestation_api')
}

$coverageLevel = if (-not $isVcenter) {
    'single_esxi_host'
} elseif ($hostsTruncated) {
    'partial_vcenter_inventory'
} else {
    'vcenter_inventory'
}

$bundle = [ordered]@{
    schemaId         = $SCHEMA_ID
    schemaVersion    = $SCHEMA_VERSION
    collector        = [ordered]@{
        name       = $COLLECTOR_NAME
        version    = $COLLECTOR_VERSION
        readOnly   = $true
        durationMs = [int]$stopwatch.ElapsedMilliseconds
    }
    collectedAt      = (Get-Date).ToUniversalTime().ToString('o')
    scope            = [ordered]@{
        coverageLevel             = $coverageLevel
        collectionMethod          = 'powercli_readonly_offline_export'
        collectionSource          = if ($isVcenter) { "vcenter:$($viConn.Name)" } else { "esxi:$($viConn.Name)" }
        includesVcenter           = $isVcenter
        singleHostSnapshot        = (-not $isVcenter)
        vcenterWideClaimSupported = ($isVcenter -and (-not $hostsTruncated))
        esxiHostCountCollected    = $esxiHostsMeta.Count
        totalEsxiHostsInInventory = $totalHostsInInventory
        unsupportedAreas          = @($unsupportedAreas | Select-Object -Unique)
        limitsApplied             = [ordered]@{
            maxHosts              = $MaxHosts
            maxRecordsPerCategory = $MaxRecordsPerCategory
            maxOutputBytes        = $MaxOutputBytes
            maxRuntimeSeconds     = $MaxRuntimeSeconds
        }
        truncatedSections         = @($truncatedSections | Select-Object -Unique)
    }
    vcenter          = $vcenterObj
    esxiHosts        = @($esxiHostsMeta)
    collectionErrors = @($collectionErrors)
    modules          = [ordered]@{
        esxiHostAccess = [ordered]@{
            status         = 'ok'
            hosts          = @($esxiAccessRecords)
            hostsTruncated = $hostsTruncated
        }
        esxiIntegrity = [ordered]@{
            status         = 'partial'
            hosts          = @($esxiIntegrityRecords)
            hostsTruncated = $hostsTruncated
        }
        vcenterRbacSso = [ordered]@{
            status               = if ($isVcenter) { 'ok' } else { 'unavailable_standalone_host' }
            ssoDomain            = $null
            passwordPolicy       = $null
            lockoutPolicy        = $null
            identitySources      = $null
            vamiAccess           = $null
            roles                = if ($isVcenter) { @($rolesOut) } else { $null }
            permissions          = if ($isVcenter) { @($permsOut) } else { $null }
            rolesTruncated       = $rolesTruncated
            permissionsTruncated = $permsTruncated
        }
        vswitchPolicies = [ordered]@{
            status                           = 'ok'
            hosts                            = @($vswitchHostRecords)
            distributedSwitches              = if ($isVcenter) { @($vdsOut) } else { $null }
            physicalNetworkEvidenceCollected = $false
            switchesTruncated                = $switchesTruncated
            portGroupsTruncated              = $portGroupsTruncated
        }
        tlsCertificates = [ordered]@{
            status                = 'partial'
            esxiCertificateMode   = 'unknown'
            tlsVerificationStrict = $null
            tlsEndpoints          = @($tlsEndpoints)
            certificates          = @($certificates)
            certificatesTruncated = $false
        }
        syslogNtpPatch = [ordered]@{
            status         = 'partial'
            vcenter        = if ($isVcenter) {
                [ordered]@{
                    hostname              = [string]$viConn.Name
                    version               = [string]$viConn.Version
                    build                 = [string]$viConn.Build
                    syslogTargets         = $null
                    syslogServiceRunning  = $null
                    ntpServers            = $null
                    ntpServiceRunning     = $null
                    timeSynchronized      = $null
                    clockOffsetMs         = $null
                    lastPatchedAt         = $null
                    pendingUpdatesCount   = $null
                    patchHistoryCollected = $false
                }
            } else { $null }
            hosts          = @($syslogNtpHostRecords)
            hostsTruncated = $hostsTruncated
        }
    }
}

$json = $bundle | ConvertTo-Json -Depth 14
$json = Remove-SensitivePatterns -Text $json
$utf8Bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
if ($utf8Bytes.Length -gt $MaxOutputBytes) {
    throw "Generated VMware offline evidence bundle ($($utf8Bytes.Length) bytes) exceeds MaxOutputBytes ($MaxOutputBytes bytes). Re-run with lower -MaxHosts or -MaxRecordsPerCategory."
}

[System.IO.File]::WriteAllBytes($OutputPath, $utf8Bytes)
Write-Output "SoVaEye read-only VMware offline bundle written to $OutputPath ($($utf8Bytes.Length) bytes, coverage=$coverageLevel, hosts=$($esxiHostsMeta.Count)/$totalHostsInInventory)."
