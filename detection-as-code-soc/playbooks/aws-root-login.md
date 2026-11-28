# Playbook: AWS root account console login

- **MITRE ATT&CK:** T1078.004
- **Severity:** High
- **Rule:** `detections/sigma/cloud/aws_root_console_login.yml`

## 1. Triage
- Source IP, country, user agent, MFA used? Is there a documented break-glass activity?

## 2. Investigation
- CloudTrail: all events from the same session/IP in the last 24 hours (`CreateAccessKey`, `CreateUser`, `StopLogging`, `AttachUserPolicy`).
- Compare with previous root logins (frequency, location).

## 3. Decision
- **True positive:** unknown IP, no change ticket, followed by IAM or logging changes.
- **False positive:** approved break-glass login with a ticket.

## 4. Containment
- Rotate root password and MFA, delete any root access keys, revoke sessions, remove IAM changes made by the attacker.

## 5. Escalation
- Escalate immediately to the customer security contact for any true positive.

## 6. Documentation
- Record session details and every API call made. Recommend alerting on all root usage and enforcing hardware MFA.
