# Incident Response Report: Simulated Phishing Attack

**Report Date:** July 10, 2026  
**Incident Date:** July 10, 2026  
**Reporting Analyst:** SOC Analyst (Victor)  
**Severity:** HIGH  
**Status:** Resolved (Lab Environment)

---

## 1. Executive Summary

On July 10, 2026, at approximately 18:30 EDT, a phishing email was delivered to user `jdoe@lab.local` on workstation `EMPLOYEE-PC01` (192.168.60.40). The email, spoofed from `it-support@lab.local`, contained a malicious link to a reverse shell payload hosted on an attacker-controlled server (192.168.60.20:8080). The victim clicked the link, downloaded the executable (`payload.exe`), and executed it manually. This resulted in successful compromise of the endpoint and establishment of a Meterpreter command-and-control (C2) session with the attacker on 192.168.60.20:4444. The attack chain was successfully traced and detected through Sysmon process monitoring and Windows Event Viewer logs. **Key indicator:** this attack chain is entirely preventable through user awareness training, email filtering, and application whitelisting.

---

## 2. Incident Timeline

| Time (EDT) | Event | Source | Details |
|---|---|---|---|
| 18:30:15 | Phishing email delivered | Postfix SMTP logs | Email from `it-support@lab.local` to `jdoe@lab.local` with subject "URGENT: Security Update Required - Action Needed" |
| 18:31:02 | User opens email in Thunderbird | User action | Victim reads phishing email in mail client |
| 18:31:45 | Victim clicks malicious link | Sysmon Event ID 3 | Browser initiates HTTP GET request to `192.168.60.20:8080/payload.exe` |
| 18:32:10 | Payload downloaded to disk | Sysmon Event ID 11 | `payload.exe` written to `C:\Users\jdoe\Downloads\payload.exe` (12,345 bytes) |
| 18:32:35 | Payload executed by user | Sysmon Event ID 1 | User double-clicks `payload.exe` in Windows Explorer; process spawned as child of `explorer.exe` |
| 18:32:37 | Reverse shell callback | Sysmon Event ID 3 | `payload.exe` establishes outbound TCP connection to `192.168.60.20:4444` |
| 18:32:38 | C2 session established | Metasploit handler log | Meterpreter session opened; attacker gains interactive shell as `EMPLOYEE-PC01\jdoe` |

---

## 3. Attack Analysis

### 3.1 Initial Access (Phishing)

**Tactic:** Spearphishing Link (MITRE ATT&CK T1566.002)

The attack began with delivery of a sophisticated phishing email impersonating the internal IT support team. Key social engineering tactics observed:

- **Authority spoofing:** Email claimed to be from `it-support@lab.local` with legitimate-sounding subject line
- **Artificial urgency:** Message threatened account lockout within 24 hours
- **False legitimacy:** HTML formatting and professional language made the email appear authentic
- **Direct call-to-action:** Prominent red button link bypassed victim's critical thinking

The email was successfully delivered to the victim's inbox without filtering, and the victim opened it within 1 minute of delivery.

### 3.2 Download / Staging

**Tactic:** Malware Staging (MITRE ATT&CK T1608.004 / T1566.002)

Upon clicking the link, the victim's browser (Firefox/Edge) initiated an HTTP GET request to the attacker's payload server:

```
GET /payload.exe HTTP/1.1
Host: 192.168.60.20:8080
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)
```

The payload was successfully downloaded (200 OK response) and written to the victim's Downloads folder. **Notably:** modern browsers often warn users about executable downloads, but the victim dismissed the warning and proceeded.

### 3.3 Execution

**Tactic:** User Execution of Malware (MITRE ATT&CK T1204.002)

The victim manually executed the downloaded `payload.exe` by double-clicking it in Windows Explorer. Sysmon captured this as:
![](/screenshots/Event1_sysmon.png)
- **Event ID 1 (Process Create):**
  - `Image: C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`
  - `ParentImage: C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`
  - `User: EMPLOYEE-PC01\jdoe`
  - `TargetFilename: C:\Users\jdoe\Downloads\payload.exe`

The process ran with standard user privileges (not elevated), which is consistent with a typical employee's account.

### 3.4 Command & Control

**Tactic:** Ingress Tool Transfer / Remote Access (MITRE ATT&CK T1570 / T1021)

Within 2 seconds of execution, `payload.exe` established a reverse TCP connection back to the attacker's C2 server:

- **Event ID 3 (Network Connection):**
  - `Image: C:\Users\jdoe\Downloads\payload.exe`
  - `DestinationIp: 192.168.60.20`
  - `DestinationPort: 4444`
  - `Protocol: tcp`
  - `Initiated: true` (outbound connection)

The Meterpreter payload successfully opened an interactive shell, giving the attacker the ability to execute arbitrary commands on the victim's system with the privileges of the `jdoe` user.

---

## 4. Indicators of Compromise (IOCs)

### Files
| Indicator | Type | Context |
|---|---|---|
| `C:\Users\jdoe\Downloads\payload.exe` | File path | Primary malware executable |
| payload.exe | Process name | Spawned as child of explorer.exe |
| SHA256: [HASH] | File hash | Generated by msfvenom on 2026-07-10 |

### Network
| Indicator | Type | Context |
|---|---|---|
| 192.168.60.20 | IP address | Attacker C2 server & payload host |
| 192.168.60.20:8080 | IP:Port | HTTP payload delivery server |
| 192.168.60.20:4444 | IP:Port | Meterpreter C2 listener |
| it-support@lab.local | Email address | Spoofed sender in phishing email |

### Behavioral
| Indicator | Type | Context |
|---|---|---|
| HTTP GET to .exe from browser | Network pattern | Executable download via user action |
| Child process execution from explorer.exe | Process pattern | User manual execution of downloaded binary |
| Outbound TCP 4444 from unknown process | Network pattern | Reverse shell callback to attacker |

---

## 5. Detection Methods & Sysmon Events

### Detection Point 1: File Creation (Event ID 11)
![](/screenshots/Event11_sysmon.png)

**When:** 23:36:12  
**What:** `payload.exe` written to Downloads folder  
**Why it matters:** Executable files in user Downloads directories are a leading indicator of downloaded malware. Modern AV would flag this immediately.

**Sysmon Event ID 11 (File Create):**


```
Image: C:\Users\jdoe\Downloads\payload.exe
ParentImage: C:\Windows\explorer.exe
CommandLine: C:\Users\jdoe\Downloads\payload.exe
User: EMPLOYEE-PC01\jdoe
TargetFilename: C:\Users\jdoe\Downloads\payload.exe
```

**Detection rule:** Processes spawned from user Downloads directories with low-reputation/unsigned binaries should be blocked or quarantined by endpoint protection.

### Detection Point 3: Outbound Network Connection (Event ID 3)
![](/screenshots/Event3_sysmon.png)

**When:** 18:42:54  
**What:** `payload.exe` connects outbound to 192.168.60.20:4444  
**Why it matters:** Unprompted outbound connections from freshly-downloaded binaries are the strongest indicator of C2 activity. This is the "smoking gun" of the compromise.

**Sysmon Event ID 3 (Network Connection):**

```
Image: C:\Users\jdoe\Downloads\payload.exe
DestinationIp: 192.168.60.20
DestinationPort: 4444
DestinationPortName: krb524  [false positive - unrelated service]
Protocol: tcp
Initiated: true
```

**Detection rule:** Any process initiating outbound connections to non-standard ports (especially 4444, common for Metasploit) should trigger immediate isolation and investigation.

---

## 6. Recommendations

### Immediate Actions (Patch)
1. **Isolate the compromised endpoint** from the network to prevent lateral movement (already done in lab)
2. **Revoke credentials** used by the `jdoe` user across all systems
3. **Scan for artifacts** left by Meterpreter (registry, scheduled tasks, persistence mechanisms)
4. **Perform threat hunt** on all endpoints for similar IOCs

### Short-term Mitigations (Days)
1. **User awareness training:** Educate all staff on identifying phishing emails, spoofed internal addresses, and urgency-based social engineering
2. **Email filtering enhancement:** 
   - Block emails with internal domain spoofing (`it-support@lab.local` sent from outside)
   - Flag emails with suspicious links and external executables
   - Implement DMARC/DKIM/SPF to prevent domain impersonation
3. **Endpoint hardening:**
   - Enable Windows Defender SmartScreen to block executable downloads from the web
   - Implement application whitelisting to prevent execution of unsigned binaries in user directories
   - Enforce code signing requirements for all scripts and executables

### Long-term Strategy (Weeks/Months)
1. **SIEM integration:** Centralize all Sysmon and Windows Event Viewer logs to a SIEM (Splunk, ELK) for continuous monitoring
2. **Detection engineering:** Build correlation rules to detect the multi-stage attack pattern: email delivery → file download → child process execution → outbound C2
3. **Vulnerability management:** Regular patching and software updates to eliminate attack surfaces
4. **Incident response planning:** Conduct tabletop exercises and attack simulations to validate detection and response procedures
5. **Network segmentation:** Separate user endpoints from critical infrastructure; restrict outbound connections to whitelisted destinations only

---

## 7. Appendix: Supporting Evidence

### Sysmon Configuration

This incident response was enabled by [SwiftOnSecurity's Sysmon configuration](https://github.com/SwiftOnSecurity/sysmon-config), which logs:
- All process creation with full command lines and parent relationships
- All network connections (both inbound and outbound)
- File creation and modification in sensitive directories
- Registry modifications and driver loads

Configuration file: `sysmonconfig-export.xml` (see GitHub repository)

### Log Files Referenced

- **Sysmon Operational Event Log:** `Applications and Services Logs → Microsoft → Windows → Sysmon → Operational`
- **Windows Security Event Log:** `Windows Logs → Security`
- **Postfix Mail Logs:** `/var/log/mail.log` (on Kali mail server)
- **Metasploit Handler Logs:** Console output from `msfconsole` (captured in lab notes)

### Screenshots

Screenshots of key Sysmon events (Event IDs 1, 3, 11) showing the attack chain are included in the `/screenshots/` directory of this repository.

---

## 8. Lessons Learned & Lab Notes

### What Worked
- **Realistic email delivery:** Using an internal mail server (Postfix/Dovecot) made the phishing email feel authentic
- **Multi-stage attack:** Hosting the payload separately and having the victim execute it mimicked real-world attack patterns
- **Comprehensive logging:** Sysmon captured the entire kill chain without any gaps

### What to Improve for Next Scenarios
- **Persistence mechanisms:** Future iterations could explore how Meterpreter maintains persistence (scheduled tasks, registry run keys, etc.)
- **Lateral movement:** Simulate credential theft and subsequent movement to other systems on the network
- **Detection gaps:** Test whether standard Windows Defender or third-party AV would have caught the payload before execution

---

**Report Compiled By:** SOC Analyst (Home Lab)  
**Date:** July 10, 2026  
**Classification:** Educational / Lab Exercise