# Playbook: SSH brute force

- **MITRE ATT&CK:** T1110.001
- **Severity:** Medium (High if a login succeeded)

## 1. Triage
- Source IP, targeted accounts, number of failures per minute, target host exposed to the Internet or internal?

## 2. Investigation
- Search `/var/log/auth.log` for `Failed password` and `Accepted password|publickey` from the same IP.
- **Critical check:** any successful login after the failures? If yes, treat as compromise.
- Enrich the source IP: `python soar/enrich_alert.py --ip <ip>`

## 3. Decision
- **True positive, no success:** brute force attempt, block and monitor.
- **True positive, success:** compromise, escalate immediately.
- **False positive:** user mistyping password, misconfigured monitoring script.

## 4. Containment
- Block the IP (firewall/fail2ban), disable password authentication, enforce keys/MFA, reset the compromised account.

## 5. Escalation
- Escalate on any successful login from the attacking IP or if the account is privileged.

## 6. Documentation
- Record IP, accounts, timeline, actions. Suggest a correlation rule: N failures followed by a success.
