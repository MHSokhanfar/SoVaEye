# SoVaEye — Network & Firewall Security Assessment (Stages 8G.1 & 8G.2 — Complete 8/8 Offline)

**Domain:** `network_firewall` (`platformFamily: 'network_devices'`)  
**Bundle Schema:** `sovaeye.network_firewall.offline_bundle` (`v1.0.0`, JSON, max 512 KB)  
**Offline Normalizer:** `collectors/network/sovaeye-network-offline-normalizer.ps1` (`v1.1.0`, strictly read-only, strictly offline, secret-scrubbing)  
**Operational Coverage:** **8 / 8** Network & Firewall catalog modules implemented offline (**0** planned remaining in domain).  
**Execution Boundaries:** Only `offline` execution is operational. Remote vendor `https_rest` and `ssh` remain strictly `planned` (`HTTP 501`), and `agent` execution is explicitly `unsupported` (`HTTP 501`) for closed network appliances.

---

## 1. Authoritative Modules (8 / 8 Implemented Offline)

| # | Module ID | Bundle Section | Evidence Spec ID | Primary Security Checks | Configurable Parameters |
|---|---|---|---|---|---|
| 1 | `net_mgmt_plane_exposure` | `modules.mgmtPlane` | `net_mgmt_config` | `NET-MGMT-001..005`: Cleartext Telnet/HTTP ban, external/WAN management exposure, trusted-host ACLs & wildcard detection, SSHv2/cipher posture, executive login banner & idle timeout | `maxIdleTimeoutMinutes` (default `15`) |
| 2 | `net_aaa_tacacs_radius` | `modules.aaaAuth` | `net_aaa_config` | `NET-AAA-001..005`: Centralized TACACS+/RADIUS authentication, command authorization & accounting, local fallback boundaries, enable secret & local hash strength (Type 9/8/PBKDF2/scrypt vs Type 7/MD5/cleartext), break-glass local admin bounds | `maxLocalAdminAccounts` (default `2`) |
| 3 | `net_snmp_hardening` | `modules.snmpConfig` | `net_snmp_config` | `NET-SNMP-001..005`: SNMPv1/v2c deprecation & default community indicators, SNMPv3 AuthPriv (SHA-2 + AES), source-IP ACL restrictions, Read-Write prohibition, SNMPv3 AuthPriv trap/inform targets | `minSnmpv3AesKeyBits` (default `128`) |
| 4 | `net_firewall_any_any_rules` | `modules.firewallRules` | `net_firewall_policy_table` | `NET-FW-001..005`: Any-Any allow rules, untrusted-zone exposure of sensitive admin ports (SSH/RDP/SMB/WinRM/Telnet), implicit/explicit deny logging, allow-rule logging & security profile groups, shadowed rule detection | `maxUnloggedAllowRules` (default `0`) |
| 5 | `net_vpn_ipsec_tls_crypto` | `modules.vpnCrypto` | `net_vpn_crypto_profiles` | `NET-VPN-001..005`: IKEv1 & Aggressive Mode deprecation (IKEv2 enforcement), IPsec Phase 1/2 encryption & integrity (banning DES/3DES/NULL/MD5/SHA-1), DH Group strength & PFS, SSL-VPN TLS 1.2/1.3 & weak cipher ban, remote-access MFA & IPsec certificate/DPD hygiene | `minDhGroup` (default `14`) |
| 6 | `net_routing_protocol_auth` | `modules.routingAuth` | `net_routing_config` | `NET-RTG-001..005`: BGP neighbor cryptographic authentication (TCP-AO/MD5/SHA-2), eBGP prefix-list filtering & maximum-prefix limits, eBGP GTSM (RFC 5082 TTL Security), OSPF cryptographic authentication (HMAC-SHA-256 vs MD5/cleartext/none), OSPF `passive-interface default` hygiene | `maxBgpPrefixLimit` (default `50000`) |
| 7 | `net_l2_switchport_hardening` | `modules.l2Switchport` | `net_switchport_config` | `NET-L2-001..005`: Access port STP BPDU Guard & PortFast/Edge, DHCP Snooping & Dynamic ARP Inspection (DAI) + trust boundary validation, trunk DTP/native VLAN 1/all-VLANs hardening, unused active port shutdown & quarantine VLAN, Port-Security/802.1X NAC & storm control | `maxUnusedActivePorts` (default `0`) |
| 8 | `net_syslog_ntp_config_drift` | `modules.syslogNtpConfig` | `net_telemetry_config` | `NET-LOG-001..005`: Redundant remote Syslog & TLS/TCP transport, timestamp year/timezone precision, runtime Syslog delivery boundary, redundant authenticated NTP & runtime sync/offset boundary, running-vs-startup configuration drift & backup archiving | `maxClockOffsetMs` (default `500`) |

---

## 2. Security, Read-Only & Honesty Guarantees

- **Strictly Read-Only & Offline:** Neither SoVaEye nor `collectors/network/sovaeye-network-offline-normalizer.ps1` opens SSH, HTTPS, Telnet, SNMP, or any network connections to live network appliances.
- **Explicit Target Scope Binding:** Every module enforces `checkNetworkDeviceScopeMatch()` so an offline bundle from Device A cannot be evaluated under an authorization scoped to Device B (`DEVICE_SCOPE_MISMATCH`).
- **Automatic Secret Scrubbing:** Both the PowerShell offline normalizer (`v1.1.0`) and `src/infrastructure/modules/network/bundleSchema.ts` scrub PEM private keys, JWTs, Bearer/Basic tokens, inline URL credentials, TACACS+/RADIUS shared keys, Cisco enable secrets, Type 7/MD5/SHA/PBKDF2/scrypt password hashes, SNMP community strings, SNMPv3 auth/priv passphrases, IPsec pre-shared keys (`psk`, `psksecret`, `crypto isakmp key`), BGP neighbor passwords, OSPF authentication/MD5 keys, and `key-string` entries before evidence persistence. Any detected secret triggers `SENSITIVE_MATERIAL_REDACTED` in `collectionErrors` with zero secret leakage in findings or evidence.
- **Missing Evidence Is Never PASS:** Missing sections or omitted fields deterministically emit `insufficient_evidence` (never `pass`). Explicitly disabled subsystems (e.g., `snmpEnabled: false`, `ipsecEnabled: false`, `bgpEnabled: false`, `l2SwitchingEnabled: false`) honestly emit `not_applicable`.
- **Configuration vs. Runtime Honesty:** Offline configuration bundles never claim verified runtime packet enforcement, live BGP RIB/OSPF LSDB state, live CAM tables, live SIEM delivery, or firmware CVE status from version strings alone.
