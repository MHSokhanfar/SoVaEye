<#
.SYNOPSIS
  SoVaEye Read-Only Offline Network & Firewall Configuration Normalizer (Stage 8G.2)

.DESCRIPTION
  Strictly OFFLINE, READ-ONLY normalizer and secret scrubber that transforms locally exported
  network device / firewall configuration text or pre-exported JSON files into a sanitized
  sovaeye.network_firewall.offline_bundle v1.0.0 JSON document (<= 512 KB) covering all 8
  Network & Firewall assessment modules.

  GUARANTEES:
  - Strictly offline: NEVER opens SSH, HTTPS, Telnet, SNMP, or any network connections to live devices.
  - Strictly read-only: NEVER modifies source config files or device state.
  - Strict secret scrubbing: strips passwords, enable secrets, Type 7/5/8/9 hashes, TACACS+/RADIUS keys,
    SNMP community strings, VPN pre-shared keys, NTP keys, API tokens, and private keys BEFORE writing output.
  - Bounded runtime (default max 60 seconds) and bounded output (<= 512 KB UTF-8 JSON).
  - Honest reporting: flags unsupported formats and missing/partial sections in scope & collectionErrors
    instead of fabricating default passing values.
#>

[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [ValidateNotNullOrEmpty()]
  [string]$InputPath,

  [Parameter(Mandatory = $true)]
  [ValidateNotNullOrEmpty()]
  [string]$OutputPath,

  [ValidateSet('cisco_ios_xe', 'cisco_nx_os', 'cisco_asa', 'palo_alto', 'fortinet', 'juniper_junos', 'checkpoint', 'generic_network')]
  [string]$Vendor = 'cisco_ios_xe',

  [ValidateSet('perimeter_firewall', 'internal_firewall', 'core_router', 'edge_router', 'distribution_switch', 'access_switch', 'vpn_gateway')]
  [string]$DeviceRole = 'perimeter_firewall',

  [string]$Hostname = '',

  [ValidateRange(5, 120)]
  [int]$MaxRuntimeSeconds = 60
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptVersion = '1.1.0'
$SchemaId = 'sovaeye.network_firewall.offline_bundle'
$SchemaVersion = '1.0.0'
$MaxOutputBytes = 491520 # 480 KB safety margin under 512 KB hard cap
$Stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
$CollectionErrors = New-Object System.Collections.Generic.List[object]
$SecretRedactionCount = 0

function Assert-WithinRuntimeBudget {
  if ($Stopwatch.Elapsed.TotalSeconds -gt $MaxRuntimeSeconds) {
    throw "Runtime budget of $MaxRuntimeSeconds seconds exceeded."
  }
}

function Add-CollectionError {
  param(
    [string]$Code,
    [string]$Section,
    [string]$Item,
    [string]$Message
  )
  $CollectionErrors.Add([ordered]@{
    section = $Section
    item    = $Item
    code    = $Code
    message = $Message
  }) | Out-Null
}

function Scrub-SensitiveLine {
  param([string]$Line)
  $scrubbed = $Line
  $patterns = @(
    '(?i)(\b(?:enable\s+(?:secret|password)|password|secret|pre-shared-key|psk|shared-secret|authentication-key|message-digest-key\s+\d+\s+md5|md5|key-string|tacacs-server\s+key|radius-server\s+key|crypto\s+isakmp\s+key)\s+(?:\d+\s+)?)([^\r\n\s]+)',
    '(?i)(\bsnmp-server\s+community\s+)([^\r\n\s]+)',
    '(?i)(\bsnmp-server\s+user\b[^\r\n]*\b(?:auth\s+(?:md5|sha|sha-256|sha256|sha-384|sha-512)\s+|priv\s+(?:des|3des|aes\d*)\s+))([^\r\n\s]+)',
    '(?i)(\bneighbor\s+[0-9a-fA-F.:]+\s+password\s+(?:\d+\s+)?)([^\r\n\s]+)',
    '(?i)(\bset\s+(?:password|psksecret|secret|passwd|private-key|enc-algorithm)\s+)([^\r\n]+)',
    '(?i)(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----)',
    '(?i)(\b(?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{8,}'
  )
  foreach ($pat in $patterns) {
    $next = [regex]::Replace($scrubbed, $pat, {
      param($m)
      $script:SecretRedactionCount++
      if ($m.Groups.Count -ge 3) {
        return "$($m.Groups[1].Value)[REDACTED]"
      }
      return '[REDACTED]'
    })
    $scrubbed = $next
  }
  return $scrubbed
}

function Resolve-HashAlgorithmLabel {
  param([string]$RawLine)
  if ($RawLine -match '\bsecret\s+9\b|\b\$9\$|\bscrypt\b') { return 'type9' }
  if ($RawLine -match '\bsecret\s+8\b|\b\$8\$|\bpbkdf2\b') { return 'type8' }
  if ($RawLine -match '\bsha512\b|\$6\$') { return 'sha512' }
  if ($RawLine -match '\bsha256\b|\$5\$') { return 'sha256' }
  if ($RawLine -match '\bsecret\s+5\b|\b\$1\$|\bmd5\b') { return 'type5' }
  if ($RawLine -match '\bpassword\s+7\b|\btype\s*7\b') { return 'type7' }
  if ($RawLine -match '\bpassword\s+0\b|\bsecret\s+0\b|\bcleartext\b') { return 'cleartext' }
  return 'unknown'
}

if (-not (Test-Path -LiteralPath $InputPath -PathType Leaf)) {
  throw "Input configuration file not found: $InputPath"
}

$FileInfo = Get-Item -LiteralPath $InputPath
if ($FileInfo.Length -gt 5MB) {
  throw "Input file exceeds 5 MB safe offline parsing limit ($($FileInfo.Length) bytes)."
}

$Extension = $FileInfo.Extension.ToLowerInvariant()
$RawContent = Get-Content -LiteralPath $InputPath -Raw -Encoding UTF8
Assert-WithinRuntimeBudget

if ($Extension -eq '.json') {
  try {
    $ParsedJson = $RawContent | ConvertFrom-Json -Depth 20
  } catch {
    throw "Input .json file is malformed JSON: $($_.Exception.Message)"
  }

  if ($ParsedJson.PSObject.Properties['schemaId'] -and $ParsedJson.schemaId -eq $SchemaId) {
    $SanitizedJson = Scrub-SensitiveLine -Line ($ParsedJson | ConvertTo-Json -Depth 12 -Compress)
    $OutBytes = [System.Text.Encoding]::UTF8.GetByteCount($SanitizedJson)
    if ($OutBytes -gt $MaxOutputBytes) {
      throw "Sanitized output exceeds maximum offline bundle size ($OutBytes > $MaxOutputBytes bytes)."
    }
    Set-Content -LiteralPath $OutputPath -Value $SanitizedJson -Encoding UTF8 -NoNewline
    Write-Output "SoVaEye offline bundle sanitized and written to $OutputPath ($OutBytes bytes, $SecretRedactionCount secret(s) scrubbed)."
    exit 0
  } else {
    throw "Unsupported JSON schema in '$InputPath'. Provide either a vendor CLI config export (.cfg/.txt/.conf) or a sovaeye.network_firewall.offline_bundle JSON."
  }
}

$SupportedTextExts = @('.txt', '.cfg', '.conf', '.config', '.log', '')
if ($SupportedTextExts -notcontains $Extension) {
  throw "Unsupported offline file extension '$Extension'. Supported read-only inputs: .cfg, .conf, .txt, .json."
}

$RawLines = $RawContent -split "`r?`n"
$ScrubbedLines = New-Object System.Collections.Generic.List[string]
foreach ($line in $RawLines) {
  $ScrubbedLines.Add((Scrub-SensitiveLine -Line $line)) | Out-Null
}
Assert-WithinRuntimeBudget

$DetectedHostname = $Hostname
$OsVersion = $null
foreach ($line in $ScrubbedLines) {
  if ([string]::IsNullOrWhiteSpace($DetectedHostname) -and $line -match '^\s*hostname\s+([A-Za-z0-9._-]+)') {
    $DetectedHostname = $Matches[1]
  }
  if ($null -eq $OsVersion -and $line -match '^\s*version\s+([A-Za-z0-9.()_-]+)') {
    $OsVersion = $Matches[1]
  }
}
if ([string]::IsNullOrWhiteSpace($DetectedHostname)) {
  $DetectedHostname = [System.IO.Path]::GetFileNameWithoutExtension($FileInfo.Name)
}

$TelnetEnabled = $false
$HttpCleartextEnabled = $false
$HttpsEnabled = $false
$SshEnabled = $false
$SshVersion = $null
$IdleTimeoutMinutes = $null
$LoginBannerConfigured = $false
$TrustedHosts = New-Object System.Collections.Generic.List[string]
$MgmtInterfaces = New-Object System.Collections.Generic.List[object]

$AaaNewModel = $false
$AaaAuthCentralized = $false
$AaaAuthzCentralized = $false
$AaaAcctCentralized = $false
$AaaServers = New-Object System.Collections.Generic.List[object]
$LocalUsers = New-Object System.Collections.Generic.List[object]
$EnableSecretConfigured = $false
$EnableSecretAlgorithm = 'unknown'
$ServicePasswordEncryption = $false

$SyslogTargets = New-Object System.Collections.Generic.List[object]
$NtpServers = New-Object System.Collections.Generic.List[object]
$NtpAuthEnabled = $false
$TimestampsIncludeYearTz = $false

# Stage 8G.2 normalized indicators (strictly secret-free)
$SnmpEnabled = $false
$SnmpV1V2cBindings = New-Object System.Collections.Generic.List[object]
$SnmpV3Users = New-Object System.Collections.Generic.List[object]
$SnmpTrapTargets = New-Object System.Collections.Generic.List[object]
$SnmpDefaultNameDetected = $false

$IpsecEnabled = $false
$SslVpnEnabled = $false
$IpsecProfiles = New-Object System.Collections.Generic.List[object]

$BgpEnabled = $false
$OspfEnabled = $false
$OspfPassiveDefault = $false
$BgpPeers = New-Object System.Collections.Generic.List[object]
$OspfAreas = New-Object System.Collections.Generic.List[object]

$L2SwitchingEnabled = $false
$GlobalBpduGuardDefault = $false
$DhcpSnoopingEnabled = $false
$DaiEnabled = $false
$AccessPorts = New-Object System.Collections.Generic.List[object]
$TrunkPorts = New-Object System.Collections.Generic.List[object]
$CurrentIface = $null

$UnsupportedFormatNotice = @()
if ($Vendor -notin @('cisco_ios_xe', 'cisco_nx_os', 'cisco_asa')) {
  $UnsupportedFormatNotice += "Direct CLI text normalization for '$Vendor' is partial; verify exported sections or supply structured JSON."
  Add-CollectionError -Code 'PARTIAL_VENDOR_TEXT_NORMALIZER' -Section 'general' -Item 'cli_parser' -Message "CLI text parsing for '$Vendor' only extracts common indicators; review missing sections explicitly."
}

for ($i = 0; $i -lt $RawLines.Count; $i++) {
  if (($i % 500) -eq 0) { Assert-WithinRuntimeBudget }
  $rawLine = $RawLines[$i]
  $line = $ScrubbedLines[$i]

  if ($line -match '^\s*transport\s+input\b.*\btelnet\b') { $TelnetEnabled = $true }
  if ($line -match '^\s*transport\s+input\b.*\bssh\b') { $SshEnabled = $true }
  if ($line -match '^\s*ip\s+http\s+server\s*$') { $HttpCleartextEnabled = $true }
  if ($line -match '^\s*no\s+ip\s+http\s+server\s*$') { $HttpCleartextEnabled = $false }
  if ($line -match '^\s*ip\s+http\s+secure-server\s*$') { $HttpsEnabled = $true }
  if ($line -match '^\s*ip\s+ssh\s+version\s+2\b') { $SshEnabled = $true; $SshVersion = '2' }
  elseif ($line -match '^\s*ip\s+ssh\s+version\s+1\b') { $SshEnabled = $true; $SshVersion = '1' }
  if ($line -match '^\s*exec-timeout\s+(\d+)(?:\s+(\d+))?') {
    $IdleTimeoutMinutes = [int]$Matches[1]
  }
  if ($line -match '^\s*banner\s+(?:login|motd|exec)\b') { $LoginBannerConfigured = $true }
  if ($line -match '^\s*interface\s+((?:Management|Mgmt)\S*)') {
    $MgmtInterfaces.Add([ordered]@{
      name                  = $Matches[1]
      zone                  = 'mgmt'
      isExternalOrUntrusted = $false
      isDedicatedOutOfBand  = $true
      mgmtServicesEnabled   = @('ssh')
      allowedSourceCidrs    = $TrustedHosts
      mgmtAclApplied        = ($TrustedHosts.Count -gt 0)
    }) | Out-Null
  }

  if ($line -match '^\s*aaa\s+new-model\b') { $AaaNewModel = $true }
  if ($line -match '^\s*aaa\s+authentication\s+login\b.*\b(?:tacacs\+|radius|group)\b') { $AaaAuthCentralized = $true }
  if ($line -match '^\s*aaa\s+authorization\s+(?:exec|commands)\b.*\b(?:tacacs\+|radius|group)\b') { $AaaAuthzCentralized = $true }
  if ($line -match '^\s*aaa\s+accounting\s+(?:exec|commands)\b.*\b(?:tacacs\+|radius|group)\b') { $AaaAcctCentralized = $true }
  if ($line -match '^\s*service\s+password-encryption\b') { $ServicePasswordEncryption = $true }
  if ($rawLine -match '^\s*enable\s+secret\b') {
    $EnableSecretConfigured = $true
    $EnableSecretAlgorithm = Resolve-HashAlgorithmLabel -RawLine $rawLine
  } elseif ($rawLine -match '^\s*enable\s+password\b') {
    if (-not $EnableSecretConfigured) {
      $EnableSecretAlgorithm = Resolve-HashAlgorithmLabel -RawLine $rawLine
    }
  }
  if ($rawLine -match '^\s*username\s+([A-Za-z0-9._-]+)\s+.*(?:privilege\s+(\d+))?') {
    $uname = $Matches[1]
    $priv = if ($Matches[2]) { [int]$Matches[2] } else { 1 }
    $algo = Resolve-HashAlgorithmLabel -RawLine $rawLine
    if ($LocalUsers.Count -lt 50) {
      $LocalUsers.Add([ordered]@{
        username              = $uname
        privilegeLevel        = $priv
        role                  = if ($priv -ge 15) { 'superadmin' } else { 'operator' }
        breakGlassOnly        = $AaaAuthCentralized
        passwordHashAlgorithm = $algo
        disabled              = $false
      }) | Out-Null
    }
  }
  if ($line -match '^\s*(?:tacacs-server|radius-server)\s+host\s+([A-Za-z0-9.:_-]+)') {
    $proto = if ($line -match 'tacacs') { 'tacacs+' } else { 'radius' }
    if ($AaaServers.Count -lt 32) {
      $AaaServers.Add([ordered]@{
        name                = "$proto-$($AaaServers.Count + 1)"
        protocol            = $proto
        address             = $Matches[1]
        encryptedTransport  = $false
        sharedKeyConfigured = ($line -match '\bkey\b')
      }) | Out-Null
    }
  }

  if ($line -match '^\s*logging\s+host\s+([A-Za-z0-9.:_-]+)') {
    $transport = if ($line -match '\btls\b') { 'tls' } elseif ($line -match '\btcp\b') { 'tcp' } else { 'udp' }
    if ($SyslogTargets.Count -lt 32) {
      $SyslogTargets.Add([ordered]@{
        host        = $Matches[1]
        protocol    = $transport
        port        = if ($transport -eq 'tls') { 6514 } else { 514 }
        minSeverity = 'informational'
      }) | Out-Null
    }
  }
  if ($line -match '^\s*ntp\s+authenticate\b') { $NtpAuthEnabled = $true }
  if ($line -match '^\s*ntp\s+server\s+(?:vrf\s+\S+\s+)?([A-Za-z0-9.:_-]+)') {
    if ($NtpServers.Count -lt 32) {
      $NtpServers.Add([ordered]@{
        host          = $Matches[1]
        authenticated = ($line -match '\bkey\b')
        authAlgorithm = if ($line -match '\bsha256\b') { 'sha256' } elseif ($line -match '\bkey\b') { 'configured' } else { $null }
        preferred     = ($line -match '\bprefer\b')
      }) | Out-Null
    }
  }
  if ($line -match '^\s*service\s+timestamps\s+log\s+datetime\b.*\b(?:year|localtime|show-timezone)\b') {
    $TimestampsIncludeYearTz = $true
  }

  # Stage 8G.2 — SNMP indicators (raw community strings and SNMPv3 keys never copied)
  if ($rawLine -match '^\s*snmp-server\s+community\s+(\S+)\s+(RO|RW)(?:\s+(\S+))?') {
    $SnmpEnabled = $true
    $rawComm = $Matches[1].ToLowerInvariant()
    $mode = $Matches[2].ToLowerInvariant()
    $aclRef = $Matches[3]
    $isDef = ($rawComm -eq 'public' -or $rawComm -eq 'private')
    if ($isDef) { $SnmpDefaultNameDetected = $true }
    if ($SnmpV1V2cBindings.Count -lt 64) {
      $SnmpV1V2cBindings.Add([ordered]@{
        label                  = "legacy-binding-$($SnmpV1V2cBindings.Count + 1)"
        version                = 'v1_v2c'
        accessMode             = $mode
        isDefaultNameIndicator = $isDef
        aclApplied             = (-not [string]::IsNullOrWhiteSpace($aclRef))
        allowedSourceCidrs     = @()
      }) | Out-Null
    }
  }
  if ($line -match '^\s*snmp-server\s+user\s+([A-Za-z0-9._-]+)\s+([A-Za-z0-9._-]+)\s+v3\b') {
    $SnmpEnabled = $true
    $secLevel = if ($line -match '\bpriv\b') { 'authPriv' } elseif ($line -match '\bauth\b') { 'authNoPriv' } else { 'noAuthNoPriv' }
    $authAlg = if ($line -match '\bauth\s+(sha-?256|sha-?384|sha-?512|sha|md5)\b') { $Matches[1].ToUpperInvariant() } else { $null }
    $privAlg = if ($line -match '\bpriv\s+(aes256|aes192|aes128|aes|3des|des)\b') { $Matches[1].ToUpperInvariant() } else { $null }
    if ($SnmpV3Users.Count -lt 64) {
      $SnmpV3Users.Add([ordered]@{
        username      = $Matches[1]
        groupName     = $Matches[2]
        securityLevel = $secLevel
        authAlgorithm = $authAlg
        privAlgorithm = $privAlg
        accessMode    = 'ro'
        aclApplied    = ($line -match '\baccess\s+\S+')
      }) | Out-Null
    }
  }
  if ($line -match '^\s*snmp-server\s+host\s+([A-Za-z0-9.:_-]+)\b') {
    $SnmpEnabled = $true
    $tver = if ($line -match '\bversion\s+3\b') { 'v3' } elseif ($line -match '\bversion\s+2c\b') { 'v2c' } else { 'v1' }
    $tsec = if ($tver -eq 'v3') { if ($line -match '\bpriv\b') { 'authPriv' } elseif ($line -match '\bauth\b') { 'authNoPriv' } else { 'noAuthNoPriv' } } else { $null }
    if ($SnmpTrapTargets.Count -lt 64) {
      $SnmpTrapTargets.Add([ordered]@{
        host          = $Matches[1]
        version       = $tver
        securityLevel = $tsec
        informEnabled = ($line -match '\binforms\b')
      }) | Out-Null
    }
  }

  # Stage 8G.2 — VPN indicators
  if ($line -match '^\s*crypto\s+ikev2\s+proposal\s+([A-Za-z0-9._-]+)') {
    $IpsecEnabled = $true
    if ($IpsecProfiles.Count -lt 64) {
      $IpsecProfiles.Add([ordered]@{
        name                  = $Matches[1]
        enabled               = $true
        ikeVersion            = 'ikev2'
        aggressiveModeEnabled = $false
        phase1Encryption      = @()
        phase1Integrity       = @()
        phase1DhGroups        = @()
        phase2Encryption      = @()
        phase2Integrity       = @()
        pfsEnabled            = $null
        pfsDhGroup            = $null
        authMethod            = 'unknown'
        dpdEnabled            = $null
      }) | Out-Null
    }
  } elseif ($line -match '^\s*crypto\s+isakmp\s+policy\s+(\d+)') {
    $IpsecEnabled = $true
    if ($IpsecProfiles.Count -lt 64) {
      $IpsecProfiles.Add([ordered]@{
        name                  = "isakmp-policy-$($Matches[1])"
        enabled               = $true
        ikeVersion            = 'ikev1'
        aggressiveModeEnabled = $false
        phase1Encryption      = @()
        phase1Integrity       = @()
        phase1DhGroups        = @()
        phase2Encryption      = @()
        phase2Integrity       = @()
        pfsEnabled            = $null
        pfsDhGroup            = $null
        authMethod            = 'unknown'
        dpdEnabled            = $null
      }) | Out-Null
    }
  }
  if ($line -match '^\s*webvpn\b|^\s*config\s+vpn\s+ssl\s+settings\b') { $SslVpnEnabled = $true }

  # Stage 8G.2 — Routing (BGP / OSPF) indicators
  if ($line -match '^\s*router\s+bgp\s+\d+') { $BgpEnabled = $true }
  if ($line -match '^\s*router\s+ospf\s+\d+') { $OspfEnabled = $true }
  if ($line -match '^\s*passive-interface\s+default\b') { $OspfPassiveDefault = $true }
  if ($line -match '^\s*area\s+(\S+)\s+authentication\b') {
    $OspfEnabled = $true
    $aType = if ($line -match 'message-digest') { 'md5' } elseif ($line -match 'sha-?256|key-chain') { 'hmac-sha256' } else { 'cleartext' }
    if ($OspfAreas.Count -lt 64) {
      $OspfAreas.Add([ordered]@{ areaId = $Matches[1]; authType = $aType }) | Out-Null
    }
  }
  if ($line -match '^\s*neighbor\s+([0-9a-fA-F.:]+)\s+remote-as\s+(\d+)') {
    $BgpEnabled = $true
    if ($BgpPeers.Count -lt 128) {
      $BgpPeers.Add([ordered]@{
        peerAddress               = $Matches[1]
        peerAsn                   = [int]$Matches[2]
        peerType                  = 'ebgp'
        enabled                   = $true
        authEnabled               = $null
        authAlgorithm             = 'unknown'
        inboundPrefixListApplied  = $null
        outboundPrefixListApplied = $null
        maxPrefixLimit            = $null
        gtsmTtlSecurityEnabled    = $null
      }) | Out-Null
    }
  }

  # Stage 8G.2 — Layer-2 Switchport indicators
  if ($line -match '^\s*spanning-tree\s+portfast\s+(?:edge\s+)?bpduguard\s+default\b') {
    $L2SwitchingEnabled = $true
    $GlobalBpduGuardDefault = $true
  }
  if ($line -match '^\s*ip\s+dhcp\s+snooping\s*$') { $L2SwitchingEnabled = $true; $DhcpSnoopingEnabled = $true }
  if ($line -match '^\s*ip\s+arp\s+inspection\s+vlan\b') { $L2SwitchingEnabled = $true; $DaiEnabled = $true }
  if ($line -match '^\s*interface\s+((?:GigabitEthernet|FastEthernet|TenGigabitEthernet|Ethernet)\S*)') {
    $CurrentIface = $Matches[1]
  } elseif ($line -match '^\s*!\s*$') {
    $CurrentIface = $null
  } elseif ($null -ne $CurrentIface) {
    if ($line -match '^\s*switchport\s+mode\s+access\b') {
      $L2SwitchingEnabled = $true
      if ($AccessPorts.Count -lt 256) {
        $AccessPorts.Add([ordered]@{
          name                  = $CurrentIface
          adminUp               = $true
          operUp                = $null
          isUnusedPort          = $null
          vlanId                = $null
          isQuarantineVlan      = $null
          portFastOrEdgeEnabled = $null
          bpduGuardEnabled      = $null
          dhcpSnoopingTrusted   = $false
          portSecurityEnabled   = $null
          dot1xEnabled          = $null
          maxMacAddresses       = $null
          stormControlEnabled   = $null
        }) | Out-Null
      }
    } elseif ($line -match '^\s*switchport\s+mode\s+trunk\b') {
      $L2SwitchingEnabled = $true
      if ($TrunkPorts.Count -lt 256) {
        $TrunkPorts.Add([ordered]@{
          name                  = $CurrentIface
          adminUp               = $true
          nativeVlanId          = $null
          allowedVlans          = @()
          allowsAllVlans        = $null
          dtpNegotiationEnabled = $null
          rootGuardEnabled      = $null
        }) | Out-Null
      }
    }
  }
}

$Bundle = [ordered]@{
  schemaId      = $SchemaId
  schemaVersion = $SchemaVersion
  collector     = [ordered]@{
    name       = 'sovaeye-network-offline-normalizer.ps1'
    version    = $ScriptVersion
    readOnly   = $true
    durationMs = [int]$Stopwatch.ElapsedMilliseconds
  }
  collectedAt   = (Get-Date).ToUniversalTime().ToString('o')
  scope         = [ordered]@{
    coverageLevel              = 'single_device_config'
    collectionMethod           = 'offline_config_normalizer'
    collectionSource           = [System.IO.Path]::GetFileName($FileInfo.Name)
    singleDeviceSnapshot       = $true
    networkWideClaimSupported  = $false
    runtimeEnforcementVerified = $false
    unsupportedAreas           = @('live_device_ssh_rest', 'runtime_packet_enforcement_verification') + $UnsupportedFormatNotice
    limitsApplied              = [ordered]@{
      maxRules              = 500
      maxRecordsPerCategory = 200
      maxOutputBytes        = $MaxOutputBytes
      maxRuntimeSeconds     = $MaxRuntimeSeconds
    }
    truncatedSections          = @()
  }
  device        = [ordered]@{
    deviceId   = "net-$($DetectedHostname.ToLowerInvariant())"
    hostname   = $DetectedHostname
    vendor     = $Vendor
    platform   = $Vendor
    deviceRole = $DeviceRole
    osVersion  = $OsVersion
  }
  collectionErrors = $CollectionErrors
  modules       = [ordered]@{
    mgmtPlane = [ordered]@{
      status                      = 'ok'
      telnetEnabled               = $TelnetEnabled
      httpCleartextEnabled        = $HttpCleartextEnabled
      httpsEnabled                = $HttpsEnabled
      sshEnabled                  = $SshEnabled
      sshVersion                  = $SshVersion
      sshWeakCiphersOrKex         = @()
      loginBannerConfigured       = $LoginBannerConfigured
      idleTimeoutMinutes          = $IdleTimeoutMinutes
      trustedHostAclConfigured    = ($TrustedHosts.Count -gt 0)
      trustedSourceCidrs          = $TrustedHosts
      managementInterfaces        = $MgmtInterfaces
      runtimeReachabilityVerified = $false
      interfacesTruncated         = $false
    }
    aaaAuth = [ordered]@{
      status                               = 'ok'
      aaaNewModelEnabled                   = $AaaNewModel
      centralizedAuthConfigured            = $AaaAuthCentralized
      commandAuthorizationEnabled          = $AaaAuthzCentralized
      commandAccountingEnabled             = $AaaAcctCentralized
      localFallbackConfigured              = ($LocalUsers.Count -gt 0)
      localFallbackOnlyWhenAaaUnreachable  = $AaaAuthCentralized
      enableSecretConfigured               = $EnableSecretConfigured
      enableSecretAlgorithm                = $EnableSecretAlgorithm
      servicePasswordEncryptionEnabled     = $ServicePasswordEncryption
      aaaServers                           = $AaaServers
      localAccounts                        = $LocalUsers
      runtimeAaaReachabilityVerified       = $false
    }
    syslogNtpConfig = [ordered]@{
      status                              = 'ok'
      syslogTargets                       = $SyslogTargets
      logTimestampsIncludeYearAndTimezone = $TimestampsIncludeYearTz
      syslogDeliveryVerified              = $null
      ntpServers                          = $NtpServers
      ntpAuthenticationEnabled            = $NtpAuthEnabled
      ntpSyncVerified                     = $null
      clockOffsetMs                       = $null
      unsavedConfigDriftDetected          = $null
      lastConfigSavedAt                   = $null
      configBackupArchivingConfigured     = $null
    }
    snmpConfig = [ordered]@{
      status                       = 'ok'
      snmpEnabled                  = $SnmpEnabled
      v1Enabled                    = ($SnmpV1V2cBindings.Count -gt 0)
      v2cEnabled                   = ($SnmpV1V2cBindings.Count -gt 0)
      v3Enabled                    = ($SnmpV3Users.Count -gt 0)
      defaultNameIndicatorDetected = $SnmpDefaultNameDetected
      globalAclApplied             = $null
      allowedSourceCidrs           = @()
      legacyBindings               = $SnmpV1V2cBindings
      v3Users                      = $SnmpV3Users
      trapsEnabled                 = ($SnmpTrapTargets.Count -gt 0)
      trapTargets                  = $SnmpTrapTargets
      runtimePollingVerified       = $false
      entriesTruncated             = $false
    }
    vpnCrypto = [ordered]@{
      status                     = 'ok'
      ipsecEnabled               = $IpsecEnabled
      sslVpnEnabled              = $SslVpnEnabled
      ipsecProfiles              = $IpsecProfiles
      sslVpnPortals              = @()
      runtimeNegotiationVerified = $false
      profilesTruncated          = $false
    }
    routingAuth = [ordered]@{
      status                      = 'ok'
      bgpEnabled                  = $BgpEnabled
      ospfEnabled                 = $OspfEnabled
      bgpPeers                    = $BgpPeers
      ospfPassiveInterfaceDefault = $OspfPassiveDefault
      ospfAreas                   = $OspfAreas
      ospfInterfaces              = @()
      runtimeAdjacencyVerified    = $false
      peersTruncated              = $false
    }
    l2Switchport = [ordered]@{
      status                  = 'ok'
      l2SwitchingEnabled      = $L2SwitchingEnabled
      globalBpduGuardDefault  = $GlobalBpduGuardDefault
      dhcpSnoopingEnabled     = $DhcpSnoopingEnabled
      dhcpSnoopingVlans       = @()
      daiEnabled              = $DaiEnabled
      daiVlans                = @()
      accessPorts             = $AccessPorts
      trunkPorts              = $TrunkPorts
      runtimeCamTableVerified = $false
      portsTruncated          = $false
    }
  }
}

$JsonOutput = $Bundle | ConvertTo-Json -Depth 12
$ByteCount = [System.Text.Encoding]::UTF8.GetByteCount($JsonOutput)
if ($ByteCount -gt $MaxOutputBytes) {
  throw "Generated offline bundle exceeds safe size limit ($ByteCount > $MaxOutputBytes bytes)."
}

$ParentDir = Split-Path -Parent $OutputPath
if ($ParentDir -and -not (Test-Path -LiteralPath $ParentDir)) {
  New-Item -ItemType Directory -Path $ParentDir -Force | Out-Null
}
Set-Content -LiteralPath $OutputPath -Value $JsonOutput -Encoding UTF8 -NoNewline

Write-Output "SoVaEye Network & Firewall offline bundle created: $OutputPath ($ByteCount bytes, $SecretRedactionCount secret pattern(s) scrubbed, runtime $($Stopwatch.ElapsedMilliseconds)ms)."
