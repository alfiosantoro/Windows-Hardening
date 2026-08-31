---
title: "Windows Server Hardening: Disable NetBIOS over TCP/IP and LLMNR"
description: "Cybersecurity-focused VAPT remediation guide for assessment, deployment, validation, rollback, and audit evidence."
author: "Alfio Santoro"
version: "1.0"
last_reviewed: "2026-08-31"
tags:
  - windows-server
  - active-directory
  - hardening
  - vapt
  - llmnr
  - netbios
  - ntlm
  - powershell
  - group-policy
---

# Windows Server Hardening: Disable NetBIOS over TCP/IP and LLMNR

## 1. Purpose

This guide describes how to assess, disable, validate, monitor, and, if required, roll back:

- **Link-Local Multicast Name Resolution (LLMNR)**
- **NetBIOS over TCP/IP (NetBT)**, including NetBIOS Name Service (NBT-NS)

The document is intended for Windows Server administrators, Active Directory engineers, cybersecurity architects, VAPT remediation teams, SOC analysts, and auditors.

> [!IMPORTANT]
> Disabling these protocols reduces exposure to name-resolution poisoning and NTLM authentication relay or capture, but it is not a complete NTLM mitigation. SMB signing, LDAP signing/channel binding, NTLM reduction, DNS hygiene, network segmentation, and least privilege remain separate controls.

---

## 2. Executive summary

LLMNR and NBT-NS are fallback or legacy name-resolution mechanisms. When normal DNS resolution does not produce the expected result, a Windows system may use local-link name-resolution mechanisms, depending on operating system configuration and the name being resolved.

An attacker with suitable network position can answer a victim's LLMNR or NBT-NS request and impersonate the requested resource. If the victim subsequently authenticates to the attacker-controlled service, NTLM authentication material may be captured or relayed.

### Security recommendation

1. Correct DNS and application dependencies first.
2. Disable LLMNR centrally through Group Policy.
3. Disable NetBIOS over TCP/IP on every relevant IPv4 interface.
4. Validate that no required WINS, legacy SMB, application, printer, NAS, OT, or multi-homed server dependency remains.
5. Apply complementary NTLM relay mitigations.
6. Preserve before-and-after evidence and perform a VAPT retest.

### Risk statement

| Item | Assessment |
|---|---|
| Threat | Name-resolution poisoning and authentication interception/relay |
| Typical prerequisite | Attacker can receive and answer applicable local network traffic or is otherwise in the authentication path |
| Potential impact | Credential exposure, unauthorized authentication, lateral movement, privilege escalation |
| Primary ATT&CK mapping | T1557.001, Name Resolution Poisoning and SMB Relay |
| Remediation priority | Risk-based; normally high in flat, user-accessible, or insufficiently segmented networks |

Do not assign severity solely from the protocol state. Consider network access, segmentation, NTLM exposure, signing requirements, server role, reachable services, and account privileges.

---

## 3. Protocol overview

### 3.1 LLMNR

LLMNR is a link-local name-resolution protocol based on the DNS packet format. Windows LLMNR uses port **5355** and sends queries using multicast on the local link.

Key characteristics:

- local-link scope;
- no dependency on a central DNS server;
- multicast, not broadcast;
- can expose name queries to other systems on the same link;
- not required when DNS and application naming are correctly designed.

> [!NOTE]
> The Group Policy is named **Turn off multicast name resolution**. Setting this policy to **Enabled** disables LLMNR. The wording is easy to misread during reviews.

### 3.2 NetBIOS over TCP/IP and NBT-NS

NetBIOS over TCP/IP provides legacy NetBIOS name and session services over TCP/IP. Relevant ports include:

| Function | Port |
|---|---:|
| NetBIOS Name Service | UDP 137, with TCP 137 also documented by Microsoft |
| NetBIOS Datagram Service | UDP 138 |
| NetBIOS Session Service | TCP 139 |
| Direct-hosted SMB, without NetBIOS transport | TCP 445 |

Modern SMB can operate directly over TCP 445. Disabling NetBIOS over TCP/IP does **not** disable SMB over TCP 445.

NetBIOS state is configured **per network interface**. A compliant result requires checking every enabled IPv4 interface, including secondary, backup, cluster, management, and newly created virtual adapters.

### 3.3 Values of `TcpipNetbiosOptions`

| Value | Meaning | Audit interpretation |
|---:|---|---|
| `0` | Use DHCP setting if available | Conditional, not proof of disablement |
| `1` | Enabled | Non-compliant |
| `2` | Disabled | Compliant for that interface |

When the value is `0`, verify the effective DHCP configuration and renew the lease. For deterministic server hardening, an explicit per-interface value of `2` is normally simpler to validate than DHCP-controlled state.

---

## 4. Attack scenario

A representative sequence is:

1. A user, service, script, or scanner requests a misspelled or nonexistent host name.
2. Conventional DNS resolution does not return the intended host.
3. The system emits an LLMNR multicast query or NBT-NS name query, if the corresponding protocol is enabled and applicable.
4. An attacker answers as though it were the requested host.
5. The victim connects to the attacker-controlled service.
6. NTLM authentication material may be exposed.
7. The attacker may attempt offline password recovery or relay the authentication to another service that accepts it and lacks appropriate protections.

```text
Victim or service
      |
      | DNS lookup does not return intended resource
      v
LLMNR multicast / NBT-NS query
      |
      | forged response
      v
Attacker-controlled endpoint
      |
      | victim attempts NTLM authentication
      v
Capture or relay opportunity
```

The victim does not transmit a reusable plaintext password. It can transmit NTLM challenge-response authentication material, which may still be security-sensitive and usable for cracking or relay depending on surrounding controls.

---

## 5. Corrections to common notes and assumptions

- **LLMNR is multicast, not broadcast.** NBT-NS commonly uses broadcast behavior.
- **A failed DNS lookup is not, by itself, proof that LLMNR or NBT-NS will run.** Effective behavior depends on policy, interface state, name format, protocol stack, and application behavior.
- **`EnableMulticast = 0` is a policy-state check, not complete behavioral proof.** Validate effective Group Policy and, for critical systems, packet behavior.
- **An absent `EnableMulticast` value means the disabling policy is not configured.** Treat it as not proven compliant, rather than assuming a guaranteed runtime state from the registry alone.
- **`TcpipNetbiosOptions = 0` means DHCP-controlled, not disabled.** Confirm DHCP option delivery and effective state.
- **NetBIOS must be checked per interface.** A single compliant adapter does not make a multi-homed server compliant.
- **Disabling NetBIOS does not disable direct-hosted SMB over TCP 445.**
- **Captured NTLM material is not the plaintext password.** Document the finding as NTLM challenge-response capture or relay exposure.
- **The FortiGate example uses DHCP option 43 to encapsulate the Microsoft vendor-specific option.** Do not describe option 43 itself as equivalent to the Windows DHCP option `001 Microsoft Disable Netbios Option` without noting the encapsulation.
- **Do not mark the issue closed from registry screenshots alone.** Include policy, interface, service-listener, functional, and, where justified, network evidence.

---

## 6. Preconditions and dependency assessment

Before changing production servers, identify:

- WINS servers and WINS client settings;
- legacy Windows versions or applications using NetBT;
- SMB/CIFS devices that do not support direct-hosted SMB over TCP 445;
- NAS appliances, multifunction printers, scanners, backup systems, and management appliances;
- OT, industrial, laboratory, or building-management systems;
- scripts using short, unqualified, or incorrect UNC paths;
- applications relying on single-label names rather than FQDNs;
- multi-homed servers, clusters, VPN interfaces, RRAS, and dynamically created virtual adapters;
- monitoring or vulnerability scanners that initiate NTLM authentication;
- firewall dependencies on UDP 137/138 or TCP 139;
- DNS suffix search-list and dynamic registration health.

### Recommended pre-change tests

- resolve required hosts through DNS using FQDNs;
- test required SMB shares over TCP 445;
- validate application startup, service accounts, scheduled tasks, backup, monitoring, and cluster operations;
- capture the current adapter and policy state;
- document an application owner and rollback decision point.

---

## 7. Fast assessment commands

Run the following commands from an elevated shell.

### 7.1 CMD quick checks

```cmd
ipconfig /all | findstr /i "NetBIOS WINS"
nbtstat -n
netstat -ano -p udp | findstr ":137 :138 :5355"
netstat -ano -p tcp | findstr ":137 :139 :445 :5355"
gpresult /scope computer /v
```

Limitations:

- `ipconfig /all` is human-readable but localized and less suitable for automated compliance.
- `nbtstat -n` displays the local NetBIOS name table; it is supporting evidence, not the preferred authoritative configuration check.
- A listener/endpoint check alone does not prove that poisoning cannot occur.

### 7.2 NetBIOS state by active IP interface

```powershell
Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration |
    Where-Object { $_.IPEnabled } |
    Select-Object Description, InterfaceIndex, SettingID, TcpipNetbiosOptions,
        @{Name = 'NetBIOSState'; Expression = {
            switch ($_.TcpipNetbiosOptions) {
                0 { 'DHCP-controlled' }
                1 { 'Enabled' }
                2 { 'Disabled' }
                default { "Unknown ($($_.TcpipNetbiosOptions))" }
            }
        }}
```

### 7.3 NetBIOS registry state for all interfaces

```powershell
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces' |
    ForEach-Object {
        $p = Get-ItemProperty -Path $_.PSPath -Name NetbiosOptions -ErrorAction SilentlyContinue
        [pscustomobject]@{
            InterfaceKey   = $_.PSChildName
            NetbiosOptions = $p.NetbiosOptions
            State          = switch ($p.NetbiosOptions) {
                0 { 'DHCP-controlled' }
                1 { 'Enabled' }
                2 { 'Disabled' }
                default { 'Missing/Unknown' }
            }
        }
    }
```

### 7.4 LLMNR policy state

```powershell
$path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
$value = Get-ItemPropertyValue -Path $path -Name EnableMulticast -ErrorAction SilentlyContinue

[pscustomobject]@{
    RegistryPath = $path
    Value        = $value
    LLMNRState   = if ($value -eq 0) {
        'Disabled by policy'
    } elseif ($value -eq 1) {
        'Enabled by policy'
    } else {
        'Not configured or not proven disabled'
    }
}
```

Interpretation:

| `EnableMulticast` | Result |
|---:|---|
| `0` | LLMNR disabled by policy |
| `1` | LLMNR enabled by policy |
| absent | Disabling policy not configured; compliance not proven |

### 7.5 Applied policy evidence

```cmd
gpresult /h C:\Windows\Temp\GPResult-NetBIOS-LLMNR.html /scope computer
```

Review the report for:

```text
Computer Configuration
  Administrative Templates
    Network
      DNS Client
        Turn off multicast name resolution: Enabled
```

---

## 8. Consolidated read-only audit script

Save as `Test-NetBIOS-LLMNR.ps1` and run in an elevated Windows PowerShell or PowerShell session.

```powershell
[CmdletBinding()]
param(
    [string]$OutputDirectory = "$env:ProgramData\SecurityEvidence\NetBIOS-LLMNR"
)

$ErrorActionPreference = 'Stop'
New-Item -Path $OutputDirectory -ItemType Directory -Force | Out-Null
$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'

$llmnrPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
$llmnrValue = Get-ItemPropertyValue -Path $llmnrPath -Name EnableMulticast -ErrorAction SilentlyContinue

$llmnr = [pscustomobject]@{
    ComputerName = $env:COMPUTERNAME
    Control      = 'LLMNR'
    RawValue     = $llmnrValue
    Status       = if ($llmnrValue -eq 0) {
        'Compliant'
    } else {
        'NonCompliantOrNotProven'
    }
    Detail       = if ($llmnrValue -eq 0) {
        'EnableMulticast is 0: disabled by policy.'
    } elseif ($llmnrValue -eq 1) {
        'EnableMulticast is 1: enabled by policy.'
    } else {
        'EnableMulticast is absent or unexpected: disabling policy is not proven.'
    }
}

$netbios = Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration |
    Where-Object { $_.IPEnabled } |
    ForEach-Object {
        [pscustomobject]@{
            ComputerName          = $env:COMPUTERNAME
            Control               = 'NetBIOS over TCP/IP'
            Description           = $_.Description
            InterfaceIndex        = $_.InterfaceIndex
            SettingID             = $_.SettingID
            TcpipNetbiosOptions   = $_.TcpipNetbiosOptions
            Status                = if ($_.TcpipNetbiosOptions -eq 2) {
                'Compliant'
            } else {
                'NonCompliantOrNotProven'
            }
            Detail                = switch ($_.TcpipNetbiosOptions) {
                0 { 'DHCP-controlled; effective disablement requires additional validation.' }
                1 { 'Explicitly enabled.' }
                2 { 'Explicitly disabled.' }
                default { 'Unexpected or missing value.' }
            }
        }
    }

$udpEndpoints = Get-NetUDPEndpoint -ErrorAction SilentlyContinue |
    Where-Object { $_.LocalPort -in 137, 138, 5355 } |
    Select-Object LocalAddress, LocalPort, OwningProcess

$tcpConnections = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
    Where-Object { $_.LocalPort -in 137, 139, 445, 5355 } |
    Select-Object LocalAddress, LocalPort, State, OwningProcess

$llmnr | ConvertTo-Json -Depth 4 |
    Set-Content -Path "$OutputDirectory\LLMNR-$timestamp.json" -Encoding UTF8
$netbios | Export-Csv -Path "$OutputDirectory\NetBIOS-$timestamp.csv" -NoTypeInformation -Encoding UTF8
$udpEndpoints | Export-Csv -Path "$OutputDirectory\UDP-Endpoints-$timestamp.csv" -NoTypeInformation -Encoding UTF8
$tcpConnections | Export-Csv -Path "$OutputDirectory\TCP-Listeners-$timestamp.csv" -NoTypeInformation -Encoding UTF8

$summary = [pscustomobject]@{
    ComputerName     = $env:COMPUTERNAME
    Timestamp        = (Get-Date).ToString('o')
    LLMNRCompliant   = ($llmnr.Status -eq 'Compliant')
    NetBIOSCompliant = (@($netbios).Count -gt 0 -and @($netbios | Where-Object Status -ne 'Compliant').Count -eq 0)
    AdapterCount     = @($netbios).Count
    EvidencePath     = $OutputDirectory
}

$summary | Format-List
if (-not $summary.LLMNRCompliant -or -not $summary.NetBIOSCompliant) { exit 1 }
exit 0
```

The script intentionally classifies DHCP-controlled NetBIOS and absent LLMNR policy as **not proven compliant**.

---

## 9. Remediation methods

### 9.1 Disable LLMNR through Group Policy

Preferred enterprise method:

```text
Computer Configuration
  Policies
    Administrative Templates
      Network
        DNS Client
          Turn off multicast name resolution = Enabled
```

Suggested deployment flow:

1. Create or update a dedicated computer GPO.
2. Link it first to a pilot OU.
3. Use least-privilege GPO management and change control.
4. Validate scope, security filtering, WMI filters, inheritance, and conflicts.
5. Apply policy and verify with `gpresult`.
6. Expand to production rings after functional validation.

Local configuration equivalent:

```powershell
$path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
New-Item -Path $path -Force | Out-Null
New-ItemProperty -Path $path -Name EnableMulticast -PropertyType DWord -Value 0 -Force | Out-Null
```

> [!WARNING]
> In a domain environment, manage policy-backed settings through GPO or the organization's configuration-management platform. A local value can be overwritten by domain policy and can create configuration drift.

### 9.2 Disable NetBIOS through the interface UI

For a single interface:

```text
Network adapter properties
  Internet Protocol Version 4 (TCP/IPv4)
    Properties
      Advanced
        WINS
          Disable NetBIOS over TCP/IP
```

### 9.3 Disable NetBIOS using CIM/WMI

```powershell
$adapters = Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration |
    Where-Object { $_.IPEnabled }

foreach ($adapter in $adapters) {
    $result = Invoke-CimMethod -InputObject $adapter `
        -MethodName SetTcpipNetbios `
        -Arguments @{ TcpipNetbiosOptions = [uint32]2 }

    [pscustomobject]@{
        Adapter     = $adapter.Description
        InterfaceId = $adapter.SettingID
        ReturnValue = $result.ReturnValue
    }
}
```

Re-run the assessment after the change. If an adapter is recreated later, it may require the setting again, so maintain continuous compliance rather than relying on a one-time script.

### 9.4 Disable NetBIOS through the registry

A direct registry approach targets each interface key:

```powershell
$base = 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces'
Get-ChildItem -Path $base | ForEach-Object {
    New-ItemProperty -Path $_.PSPath -Name NetbiosOptions -PropertyType DWord -Value 2 -Force | Out-Null
}
```

Use the supported interface method in the previous section when practical. If registry configuration is used, test refresh/restart requirements in the applicable Windows Server version and deployment process.

### 9.5 Disable NetBIOS using Windows DHCP

Microsoft documents the vendor-class option:

```text
DHCP console
  Scope Options or Server Options
    Configure Options
      Advanced
        Vendor class: Microsoft Options
        User class: Default User Class
        001 Microsoft Disable Netbios Option
        Long value: 0x2
```

Requirements and cautions:

- the client interface must be configured to use the NetBIOS setting from DHCP;
- the policy becomes effective following correct option delivery and lease processing;
- static-IP servers do not receive the setting from a DHCP lease;
- server-level options have broader blast radius than scope-level options;
- validate the effective client state after lease renewal.

### 9.6 FortiGate DHCP implementation note

A FortiGate configuration can carry Microsoft vendor-specific data inside DHCP option 43. Example retained from the original notes:

```text
config system dhcp server
    edit <dhcp-server-id>
        config options
            edit 0
                set code 43
                set value "010400000002"
            next
        end
    next
end
```

Treat this as platform-specific configuration. Validate the FortiOS version, DHCP server ID, option encoding, client packet capture, and client effective state before production use. Do not copy the example without testing.

---

## 10. Validation after remediation

### 10.1 Configuration validation

- `EnableMulticast` exists and equals `0`.
- Every enabled IP adapter reports `TcpipNetbiosOptions = 2`.
- `gpresult` shows **Turn off multicast name resolution = Enabled** from the expected GPO.
- No unexpected GPO, local policy, startup script, DHCP lease, or configuration-management tool reverses the setting.

### 10.2 Network validation

Where packet-level assurance is required, capture traffic in an approved maintenance or test window and confirm that the server does not emit or answer unwanted traffic on:

- UDP 5355 for LLMNR;
- UDP 137 for NBT-NS;
- UDP 138 and TCP 139 for other NetBIOS over TCP/IP services.

Use a deliberately nonexistent test name only in an authorized lab or controlled production test. Avoid real privileged credentials, do not deploy rogue responders, and preserve the packet capture as sensitive security evidence.

### 10.3 Functional validation

Validate at least:

- DNS resolution using FQDN and approved short-name design;
- Kerberos authentication where expected;
- SMB access over TCP 445;
- DFS namespaces and file services;
- backup, monitoring, vulnerability scanning, patching, and remote management;
- clustering, application middleware, and scheduled tasks;
- printer, NAS, OT, or vendor integrations identified in the dependency review.

### 10.4 VAPT retest evidence

A strong evidence package includes:

- change request and implementation date;
- affected systems and approved scope;
- before and after output from the audit script;
- GPO settings and link/filter evidence;
- `gpresult` HTML for representative hosts;
- interface-by-interface NetBIOS status;
- packet capture or SOC telemetry when required;
- application owner validation;
- exceptions, owner, expiry, and compensating controls;
- VAPT retest result.

---

## 11. Complementary security controls

Disabling LLMNR and NetBIOS addresses only part of the attack path. Review these controls separately:

1. **DNS hygiene**: correct records, suffixes, decommissioned aliases, and application configuration.
2. **Kerberos-first design**: use SPNs and FQDNs correctly so approved services do not fall back unnecessarily.
3. **NTLM reduction**: inventory, audit, restrict, and progressively remove NTLM where supported.
4. **SMB signing**: require signing where compatible to reduce SMB relay exposure.
5. **LDAP protections**: review LDAP signing and channel binding on domain controllers and clients.
6. **Extended Protection for Authentication**: enable on supported services after compatibility testing.
7. **Network segmentation**: reduce the attacker's ability to observe or answer local name-resolution traffic.
8. **Host firewalling**: block unnecessary inbound and outbound UDP 137/138, TCP 139, and UDP 5355 according to architecture and testing.
9. **Least privilege**: avoid privileged accounts on general-purpose servers and workstations.
10. **Credential hygiene**: use managed service identities or accounts, unique local administrator passwords, and tiered administration.
11. **mDNS and WPAD review**: these are distinct mechanisms and require separate assessment. Disabling LLMNR and NetBIOS does not automatically disable them.

---

## 12. Detection and monitoring

Potential SOC use cases include:

- unexpected LLMNR traffic on UDP 5355;
- unexpected NBT-NS traffic on UDP 137;
- replies from endpoints that are not approved infrastructure;
- SMB or NTLM authentication following failed DNS resolution;
- registry changes to `EnableMulticast` or interface `NetbiosOptions`;
- configuration drift on newly added network interfaces;
- unusual NTLM authentication to workstations or non-server endpoints;
- relay indicators correlated across SMB, LDAP, HTTP, MSSQL, or other NTLM-capable services.

Detection logic must be tuned to local architecture. A port observation alone is not sufficient to declare compromise.

### Example read-only hunting commands

```powershell
Get-NetUDPEndpoint |
    Where-Object LocalPort -in 137, 138, 5355 |
    Sort-Object LocalPort, LocalAddress

Get-NetTCPConnection -State Listen |
    Where-Object LocalPort -in 137, 139, 445, 5355 |
    Sort-Object LocalPort, LocalAddress
```

---

## 13. Rollback

Rollback must be approved and limited to the required interfaces or pilot scope.

### LLMNR rollback

Preferred: revert or unlink the responsible GPO through change control.

Local-policy value removal:

```powershell
Remove-ItemProperty `
    -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' `
    -Name EnableMulticast `
    -ErrorAction SilentlyContinue
```

Removing the value returns the setting to **Not Configured**. It does not constitute a secure end state.

### NetBIOS rollback

Set the required interface to DHCP-controlled:

```powershell
$adapter = Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration |
    Where-Object { $_.IPEnabled -and $_.Description -eq '<exact-adapter-description>' }

Invoke-CimMethod -InputObject $adapter `
    -MethodName SetTcpipNetbios `
    -Arguments @{ TcpipNetbiosOptions = [uint32]0 }
```

Use `1` only when there is an explicitly approved need to force enablement. Record the business dependency, risk acceptance, owner, expiration, and compensating controls.

---

## 14. Exception management

Each exception should record:

| Field | Required content |
|---|---|
| Asset | Hostname, role, environment, owner |
| Dependency | Exact application, protocol, device, or vendor limitation |
| Evidence | Logs, packet capture, support statement, or failed test |
| Risk | Exposure and reachable attack path |
| Compensating controls | Segmentation, firewall ACL, SMB signing, NTLM restrictions, monitoring |
| Approval | Risk owner and cybersecurity approval |
| Expiration | Fixed review or remediation date |
| Closure criterion | Upgrade, replacement, DNS remediation, or vendor fix |

Avoid broad security-group exclusions without expiration and monitoring.

---

## 15. VAPT remediation checklist

### Assessment

- [ ] Identify affected servers and all enabled adapters.
- [ ] Capture LLMNR policy state.
- [ ] Capture NetBIOS state per adapter.
- [ ] Review DNS, WINS, SMB, application, and OT dependencies.
- [ ] Define pilot, rollback, owners, and maintenance window.

### Implementation

- [ ] Enable the GPO **Turn off multicast name resolution**.
- [ ] Set NetBIOS to `2` on every in-scope interface.
- [ ] Apply DHCP configuration only where client behavior and scope are verified.
- [ ] Record change identifiers and exact commands.

### Validation

- [ ] Confirm `EnableMulticast = 0`.
- [ ] Confirm `TcpipNetbiosOptions = 2` on each enabled adapter.
- [ ] Confirm the winning GPO through `gpresult`.
- [ ] Check relevant listeners/endpoints.
- [ ] Complete application and infrastructure smoke tests.
- [ ] Collect packet-level evidence where required.
- [ ] Complete VAPT retest.

### Governance

- [ ] Register exceptions with owner and expiry.
- [ ] Configure drift monitoring.
- [ ] Review complementary NTLM relay mitigations.
- [ ] Store evidence according to retention and access-control requirements.

---

## 16. Suggested VAPT closure statement

> LLMNR was disabled through the computer policy **Turn off multicast name resolution**, and NetBIOS over TCP/IP was disabled on each in-scope server network interface. Effective policy and interface state were verified using Group Policy Results and PowerShell/CIM output. Functional testing confirmed that approved DNS resolution and required services remained operational. Supporting evidence and any approved exceptions are attached to the change record. A VAPT retest is required for final closure.

Adapt this statement to actual evidence. Do not claim packet-level or application validation unless it was performed.

---

## 17. References

- [Microsoft Learn: LLMNR protocol overview](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-llmnrp/6806998e-034d-4c39-8398-5af8bfd52d7e)
- [Microsoft Learn: Disable NetBIOS over TCP/IP by using DHCP](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/disable-netbios-tcp-ip-using-dhcp)
- [Microsoft Learn: NetbiosOptions values](https://learn.microsoft.com/en-us/windows-hardware/customize/desktop/unattend/microsoft-windows-netbt-interfaces-interface-netbiosoptions)
- [MITRE ATT&CK T1557.001: Name Resolution Poisoning and SMB Relay](https://attack.mitre.org/techniques/T1557/001/)
- [CISA: LLMNR/NBT-NS Poisoning and SMB Relay](https://www.cisa.gov/eviction-strategies-tool/info-attack/T1557.001)
- [Fortinet Community: Disable NetBIOS over TCP/IP using DHCP](https://community.fortinet.com/t5/FortiGate/Technical-Tip-How-to-disable-NetBIOS-over-TCP-IP-using-DHCP/ta-p/195730)

---

## 18. Document maintenance

Review this document when any of the following changes:

- supported Windows Server versions;
- Active Directory security baseline;
- DHCP or FortiOS implementation;
- NTLM restriction strategy;
- SMB or LDAP signing requirements;
- VAPT finding wording or evidence standard;
- MITRE ATT&CK mapping.

All production commands must be tested in the applicable server role and operating-system build before broad deployment.

