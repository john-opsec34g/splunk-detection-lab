# 📊 Splunk Cloud Detection Lab

> Built by John Victory | SOC Analyst in Training
> GitHub: github.com/john-opsec34g

---

## Overview

A hybrid Security Information and Event Management (SIEM) lab
using Splunk Cloud to collect, monitor, and detect attack
activity simulated from a Kali Linux attack machine against a
Windows 10 victim workstation.

This lab demonstrates core SOC analyst skills: configuring
log ingestion, writing SPL detection queries, building
dashboards, and investigating security events, using the
same tools and workflows used in professional SOC environments.

> **Note on queries:** Replace `index=wineventlog` with the index name
> used in your own Splunk environment. Field names (`src_ip`, `user`,
> etc.) depend on the Splunk Add-on for Windows version. If a field is
> empty, check the fields sidebar for the raw name (for example,
> `Source_Network_Address` instead of `src_ip`).

---

## Lab Architecture

```
┌─────────────────────────────────────────────────────────┐
│                  SPLUNK CLOUD (Browser)                  │
│                                                          │
│   ┌─────────────────────────────────────────────────┐   │
│   │            Splunk Cloud Dashboard               │   │
│   │   - Search and Reporting (SPL Queries)          │   │
│   │   - SOC Detection Dashboard                     │   │
│   │   - Real-time Alert Monitoring                  │   │
│   │   - Event ID Analysis                           │   │
│   └──────────────────┬──────────────────────────────┘   │
└──────────────────────│──────────────────────────────────┘
                       │
                       │ Splunk Universal Forwarder
                       │ (forwards Windows Security,
                       │  System, and Application logs)
                       │
┌──────────────────────▼──────────────────────────────────┐
│                  DELL LAPTOP (On-Premise)                │
│                                                          │
│  ┌─────────────────────┐   ┌─────────────────────────┐  │
│  │  Windows 10 VM      │   │   Kali Linux VM         │  │
│  │  (Victim Machine)   │◄──│   (Attack Machine)      │  │
│  │                     │   │                         │  │
│  │  - Generates logs   │   │  Attack Tools:          │  │
│  │  - Universal        │   │  - Responder (LLMNR)    │  │
│  │    Forwarder        │   │  - Nmap (Port Scan)     │  │
│  │    installed        │   │  - Hydra (Brute Force)  │  │
│  │  - Sends all        │   │  - Netcat               │  │
│  │    events to        │   │                         │  │
│  │    Splunk Cloud     │   │                         │  │
│  └─────────────────────┘   └─────────────────────────┘  │
│                                                          │
│  Both VMs connected via phone hotspot — same subnet      │
└─────────────────────────────────────────────────────────┘
```

---

## Environment Details

| Component | Details |
|---|---|
| SIEM Platform | Splunk Cloud (Free 14-day trial) |
| Log Collection | Splunk Universal Forwarder on Windows 10 VM |
| Victim Machine | Windows 10 — VirtualBox VM on Dell |
| Attack Machine | Kali Linux — VirtualBox VM on Dell |
| Network | Phone hotspot — all machines same subnet |
| Detection Language | SPL (Splunk Processing Language) |
| Host Machine | Dell Latitude — 8GB RAM |

---

## Prerequisites: Windows Audit Policy

Windows does not log several of the events used in this lab by
default. These audit policies were enabled on the Windows 10 VM
(run in an elevated Command Prompt):

```cmd
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable
auditpol /set /subcategory:"Security Group Management" /success:enable /failure:enable
auditpol /set /subcategory:"Filtering Platform Connection" /success:enable /failure:enable
auditpol /set /subcategory:"Other Object Access Events" /success:enable /failure:enable
```

| Subcategory | Events it enables |
|---|---|
| Logon | 4624, 4625, 4648 |
| User Account Management | 4720, 4740 |
| Security Group Management | 4728, 4732, 4756 |
| Filtering Platform Connection | 5152, 5156 |
| Other Object Access Events | 4698 |

---

## Attacks Simulated and Detected

---

### ATTACK 1 — Port Scan Detection
**Tool used:** Nmap
**MITRE Technique:** T1046 — Network Service Discovery
**Event IDs Generated:** 5152 (packet blocked), 5156 (connection allowed) — Windows Filtering Platform

**Attack command run on Kali:**
```bash
nmap -sS -p 1-1000 <victim-ip>
```

**What this does:**
Nmap sends SYN packets to 1000 ports on the Windows 10 VM,
simulating an attacker scanning for open services before
launching a targeted attack.

**Why not Event 4625?**
A port scan does not attempt authentication, so it does not
produce failed-logon events. Port scans are visible at the
network layer: the Windows Firewall logs each blocked (5152) or
allowed (5156) connection attempt, provided the Filtering Platform
audit policy is enabled (see Prerequisites).

**SPL Detection Query:**
```
index=wineventlog sourcetype="WinEventLog:Security" EventCode IN (5152, 5156) Direction=Inbound
| bin _time span=1m
| stats dc(Destination_Port) as unique_ports, count as attempts by _time, Source_Address
| where unique_ports > 20
| sort -unique_ports
| rename Source_Address as "Source IP", unique_ports as "Unique Ports Probed", attempts as "Connection Attempts"
```

**Detection logic:**
One source IP touching more than 20 distinct destination ports
within one minute is scanning behaviour. Normal clients connect
to a handful of ports.

**Screenshot:** [Add screenshot of Splunk results here]

**Status:** ✅ Completed

---

### ATTACK 2 — LLMNR/NBT-NS Poisoning
**Tool used:** Responder
**MITRE Technique:** T1557.001 — LLMNR/NBT-NS Poisoning and SMB Relay
**Event IDs Relevant:** 5156 (outbound SMB connection from victim to attacker IP)

**Attack command run on Kali:**
```bash
sudo responder -I eth0 -rdw
```

**Trigger on Windows 10 VM:**
Open File Explorer and type `\\fileserver` in the address bar.
The name does not resolve via DNS, so Windows falls back to an
LLMNR broadcast. Responder answers it, the victim attempts to
authenticate over SMB, and Responder captures the NTLMv2 hash.

**What this simulates:**
An attacker on the same network intercepting name-resolution
broadcasts to steal password hashes without any direct
interaction with the victim.

**Important limitation:**
This attack is mostly visible on the attacker's side (Responder's
console shows the captured hash). Failed-logon events (4625) are
not reliably generated, so they are not a valid detection for this
technique. The best victim-side signal in Security logs is the
outbound SMB connection to an unexpected host.

**SPL Detection Query — Outbound SMB to unexpected hosts:**
```
index=wineventlog sourcetype="WinEventLog:Security" EventCode=5156 Direction=Outbound Destination_Port=445
| stats count, earliest(_time) as first_seen, latest(_time) as last_seen by host, Destination_Address
| convert ctime(first_seen) ctime(last_seen)
| sort -count
```

**Detection logic:**
Workstations normally connect over SMB (port 445) to a small,
known set of file servers and domain controllers. A workstation
connecting to an IP outside that set, such as the Kali VM, is
suspicious. In production, compare against an allowlist of known
servers.

**Optional additional telemetry:**
Enable NTLM auditing (`Microsoft-Windows-NTLM/Operational`,
Events 8001/8004) to log outgoing NTLM authentication to
specific servers.

**Mitigations:**
- Disable LLMNR via Group Policy (Computer Configuration >
  Administrative Templates > Network > DNS Client > Turn off
  multicast name resolution)
- Disable NetBIOS over TCP/IP on network adapters
- Require SMB signing and use long, unique passwords (cracking
  NTLMv2 hashes depends on password strength)

**Screenshot:** [Add screenshot of Responder capturing hash]
**Screenshot:** [Add screenshot of Splunk showing outbound SMB to the Kali IP]

**Status:** ✅ Completed

---

### ATTACK 3 — Brute Force Attack Detection
**Tool used:** Hydra
**MITRE Technique:** T1110.001 — Brute Force: Password Guessing
**Event IDs Generated:** 4625 (multiple), 4740 (account lockout, if a lockout policy is set)

**Attack command run on Kali:**
```bash
hydra -l administrator -P /usr/share/wordlists/rockyou.txt smb://<victim-ip>
```

**What this simulates:**
An attacker attempting to guess the administrator password
by rapidly trying many common passwords. This is one of the
most common real-world attack techniques.

**SPL Detection Query — Rate-based (5-minute window):**
```
index=wineventlog sourcetype="WinEventLog:Security" EventCode=4625
| bin _time span=5m
| stats count by _time, src_ip
| where count > 10
| sort -count
| rename src_ip as "Attacker IP", count as "Failed Attempts"
```

**SPL Detection Query — Timeline:**
```
index=wineventlog sourcetype="WinEventLog:Security" EventCode=4625
| timechart span=1m count by src_ip
```

**SPL Detection Query — Successful logon after repeated failures (possible compromise):**
```
index=wineventlog sourcetype="WinEventLog:Security" EventCode IN (4625, 4624)
| bin _time span=5m
| stats count(eval(EventCode=4625)) as failures, count(eval(EventCode=4624)) as successes by _time, src_ip
| where failures > 10 AND successes > 0
```

**SPL Detection Query — Account lockout:**
```
index=wineventlog sourcetype="WinEventLog:Security" EventCode=4740
| table _time, TargetUserName, TargetDomainName, SubjectUserName
| sort -_time
```

**Screenshot:** [Add screenshot of Hydra running on Kali]
**Screenshot:** [Add screenshot of Splunk brute force detection]

**Status:** ✅ Completed

---

### ATTACK 4 — New User Account Creation (Simulated Post-Compromise Activity)
**Tool used:** Windows `net user` command
**MITRE Technique:** T1136.001 — Create Account: Local Account
**Event IDs Generated:** 4720

**Command run on Windows 10 VM:**
```cmd
net user hacker Password123! /add
```

**What this simulates:**
An attacker who has already gained access creating a backdoor
account to maintain persistence. The command was run directly
on the victim VM to generate the telemetry, so this is a
simulation of post-compromise activity rather than a remote
attack.

**SPL Detection Query:**
```
index=wineventlog sourcetype="WinEventLog:Security" EventCode=4720
| table _time, TargetUserName, SubjectUserName, host
| sort -_time
```

**Screenshot:** [Add screenshot of Splunk showing new account]

**Status:** ✅ Completed

---

### ATTACK 5 — Privilege Escalation via Group Membership (Simulated Post-Compromise Activity)
**Tool used:** Windows `net localgroup` command
**MITRE Technique:** T1098 — Account Manipulation
**Event IDs Generated:** 4732

**Command run on Windows 10 VM:**
```cmd
net localgroup administrators hacker /add
```

**What this simulates:**
After creating a backdoor account, an attacker adds it to the
local Administrators group to gain full control of the system.
As with Attack 4, the command was run directly on the victim VM
to generate telemetry.

**SPL Detection Query:**
```
index=wineventlog sourcetype="WinEventLog:Security" EventCode=4732
| table _time, TargetUserName, MemberSid, SubjectUserName, host
| sort -_time
```

> For local group changes, `TargetUserName` holds the **group name**
> and the added member may appear as a SID (`MemberSid`) rather than
> a name. Confirm the exact field names in your Splunk fields sidebar.

**Correlation query — Account created, then escalated:**
```
index=wineventlog sourcetype="WinEventLog:Security" EventCode IN (4720, 4732)
| table _time, EventCode, TargetUserName, SubjectUserName, host
| sort _time
```

**Screenshot:** [Add screenshot of privilege escalation detection]

**Status:** ✅ Completed

---

## MITRE ATT&CK Coverage

| Tactic | Technique | ID | Detected |
|---|---|---|---|
| Discovery | Network Service Discovery | T1046 | ✅ |
| Credential Access | LLMNR/NBT-NS Poisoning and SMB Relay | T1557.001 | ⚠️ Indirect (network layer) |
| Credential Access | Brute Force: Password Guessing | T1110.001 | ✅ |
| Persistence | Create Account: Local Account | T1136.001 | ✅ |
| Persistence / Privilege Escalation | Account Manipulation | T1098 | ✅ |

---

## Key SPL Queries Written

### 1. Overall Security Event Distribution
```
index=wineventlog sourcetype="WinEventLog:Security"
| stats count by EventCode
| sort -count
| rename EventCode as "Event ID", count as "Total Count"
```

### 2. Failed Login Summary
```
index=wineventlog sourcetype="WinEventLog:Security" EventCode=4625
| stats count by src_ip, user, host
| sort -count
| head 20
```

### 3. Successful Logins After Multiple Failures
```
index=wineventlog sourcetype="WinEventLog:Security" EventCode IN (4625, 4624)
| bin _time span=5m
| stats count(eval(EventCode=4625)) as failures, count(eval(EventCode=4624)) as successes by _time, src_ip
| where failures > 10 AND successes > 0
```

### 4. Timeline of All Security Events
```
index=wineventlog sourcetype="WinEventLog:Security"
| timechart span=5m count by EventCode
```

### 5. New Accounts and Privilege Changes
```
index=wineventlog sourcetype="WinEventLog:Security" EventCode IN (4720, 4732, 4728, 4756)
| table _time, EventCode, TargetUserName, SubjectUserName, host
| sort -_time
```
*(4728 and 4756 apply to domain/universal groups, so they are relevant in an Active Directory environment.)*

### 6. Complete Security Alert Table (Security log)
```
index=wineventlog sourcetype="WinEventLog:Security" EventCode IN (4625, 4720, 4732, 4698, 4740, 4648)
| table _time, EventCode, user, src_ip, host
| sort -_time
```

### 7. New Service Installed (System log)
Event 7045 is written to the **System** log, not the Security log,
so it needs its own sourcetype:
```
index=wineventlog sourcetype="WinEventLog:System" EventCode=7045
| table _time, Service_Name, Service_File_Name, host
| sort -_time
```

---

## Splunk Dashboard Built

Created a custom SOC Detection Dashboard in Splunk Cloud
with four panels:

**Panel 1 — Event ID Distribution**
Bar chart showing count of each Windows Event ID
```
index=wineventlog sourcetype="WinEventLog:Security"
| stats count by EventCode
| sort -count
```

**Panel 2 — Failed Login Attempts Over Time**
Line chart showing the brute force attack timeline
```
index=wineventlog sourcetype="WinEventLog:Security" EventCode=4625
| timechart span=1m count by src_ip
```

**Panel 3 — Security Alerts Table**
Table of suspicious events
```
index=wineventlog sourcetype="WinEventLog:Security" EventCode IN (4625, 4720, 4732, 4698, 4740)
| table _time, EventCode, user, src_ip, host
| sort -_time
```

**Panel 4 — Top Failed-Login Source IPs**
Shows which IPs generated the most failed logons
```
index=wineventlog sourcetype="WinEventLog:Security" EventCode=4625
| stats count by src_ip
| sort -count
| head 10
```

---

## Windows Event IDs Reference

| Event ID | Log | Description | Why It Matters |
|---|---|---|---|
| 4624 | Security | Successful logon | Verify if expected; LogonType 3 or 9 with NTLM can indicate pass-the-hash |
| 4625 | Security | Failed logon | Brute force indicator |
| 4648 | Security | Logon with explicit credentials | Seen with runas and scheduled tasks; can indicate credential misuse or lateral movement |
| 4698 | Security | Scheduled task created | Persistence indicator |
| 4720 | Security | User account created | Backdoor account indicator |
| 4732 | Security | Member added to local group | Privilege escalation indicator |
| 4740 | Security | Account locked out | Brute force confirmation |
| 5152 | Security | Packet blocked by Windows Filtering Platform | Port scan indicator |
| 5156 | Security | Connection allowed by Windows Filtering Platform | Network connection visibility (scans, outbound SMB) |
| 7045 | System | New service installed | PsExec-style lateral movement, persistence |

---

## Detection Gaps and Limitations

- **Simulated post-compromise steps:** Attacks 4 and 5 were run
  locally on the victim VM, so they validate detection logic but
  do not prove an end-to-end attack chain.
- **LLMNR poisoning:** Detection is indirect (outbound SMB to an
  unexpected host). Strong prevention (disabling LLMNR, SMB
  signing) matters more than detection here.
- **Thresholds:** The values used (for example, 10 failures in
  5 minutes, 20 ports in 1 minute) are starting points. In a
  production environment they would be tuned against baseline
  traffic to reduce false positives, such as users mistyping
  passwords or vulnerability scanners.
- **Saved searches only:** Queries are saved searches and
  dashboard panels. Converting them to scheduled alerts with
  severity and response actions is the next step.
- **Trial environment:** The Splunk Cloud trial is time-limited,
  so exported searches and dashboard definitions are kept in
  this repository for reproducibility.

---

## Tools and Technologies Used

| Tool | Purpose |
|---|---|
| Splunk Cloud | Cloud SIEM platform |
| Splunk Universal Forwarder | Log collection agent |
| SPL | Splunk Processing Language for queries |
| Kali Linux | Attack simulation machine |
| Responder | LLMNR/NBT-NS poisoning tool |
| Nmap | Network port scanning |
| Hydra | Brute force password attack |
| Windows 10 | Victim machine generating logs |
| VirtualBox | Virtualisation platform |

---

## Key Lessons Learned

**1. Log volume matters**
A single attack generates many related events across
multiple Event IDs. Real SOC work requires correlating
multiple data points to understand the full picture.

**2. Context is everything**
A single failed login (Event 4625) is not an alert, because
people mistype passwords. A threshold such as 10 or more failures
from one source IP within 5 minutes is worth alerting on.
SPL queries must consider volume and frequency, not just
the presence of an event.
*(In this lab, Hydra produced [X] failed logons in [Y] minutes — fill in from your results.)*

**3. Attackers chain techniques**
Reconnaissance (port scan) typically comes before credential
attacks, and persistence (new account) before privilege
escalation. Understanding attack chains helps write better
detection logic.

**4. Detection depends on the right telemetry**
Several events in this lab (5156, 4720, 4732) only appear after
enabling the matching Windows audit policy, and some attacks
(LLMNR poisoning) are barely visible from the victim's logs at
all. A detection is only as good as the data feeding it.

**5. Both SIEM platforms matter**
This lab used Splunk. My Active Directory lab uses Microsoft
Sentinel. Being comfortable in both platforms makes me
tool-agnostic and ready for any SOC environment.

---

## Repository Structure

```
splunk-detection-lab/
├── README.md (this file)
├── SPL-Queries/
│   ├── brute-force-detection.spl
│   ├── llmnr-detection.spl
│   ├── account-creation-detection.spl
│   ├── privilege-escalation-detection.spl
│   └── port-scan-detection.spl
├── Screenshots/
│   ├── splunk-dashboard.png
│   ├── brute-force-detection.png
│   ├── llmnr-poisoning.png
│   ├── account-creation.png
│   └── privilege-escalation.png
└── Attack-Writeups/
    ├── 01-port-scan.md
    ├── 02-llmnr-poisoning.md
    ├── 03-brute-force.md
    ├── 04-account-creation.md
    └── 05-privilege-escalation.md
```

---

## Related Projects

- **SOC Investigations:** github.com/john-opsec34g/soc-analyst-labs
- **AI SOC Triage Tool:** github.com/john-opsec34g/ai-soc-triage-tool
- **Active Directory Lab:** github.com/john-opsec34g/active-directory-lab

---

## Author

**John Victory** — SOC Analyst in Training
Nigeria | Open to Remote Roles Globally

Certifications: SC-200 | AZ-500 | SC-100 | AZ-900 |
Cisco CyberOps | Security+ | Network+ | ISC2 CC

GitHub: github.com/john-opsec34g
LinkedIn: linkedin.com/in/john-victory

---

## Disclaimer

All attacks documented in this repository were conducted
in a private isolated lab environment using virtual machines
for educational 
