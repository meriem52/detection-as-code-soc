# Playbook: Possible Kerberoasting

- **MITRE ATT&CK:** T1558.003
- **Severity:** Medium (High if the targeted account is privileged)
- **Rule:** `detections/sigma/windows/kerberoasting_rc4_ticket.yml`

## 1. Triage
- Which account requested tickets (`TargetUserName`), from which IP, for which `ServiceName`?
- Burst of 4769 events for many different services from one account = strong indicator.

## 2. Investigation
- Count distinct service names requested by the same account in 5 minutes.
- Is the source host a known admin workstation? Any prior suspicious activity from it (PowerShell, Rubeus-like tool names)?
- Identify service accounts targeted: privileged? weak password? old password?

## 3. Decision
- **True positive:** one account requests many SPNs with RC4, unusual source host.
- **False positive:** a legacy application that only supports RC4 and requests a single known SPN.

## 4. Remediation
- Reset passwords of targeted service accounts (long random), move to gMSA where possible, enforce AES encryption.
- Disable or investigate the requesting account and host.

## 5. Escalation
- Escalate if privileged service accounts were targeted or if the source host shows other malicious activity.

## 6. Documentation
- Record accounts targeted, time window, remediation. Propose a threshold-based correlation rule.
