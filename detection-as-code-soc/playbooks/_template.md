# Playbook: <alert name>

- **MITRE ATT&CK:** <technique>
- **Severity:** <low/medium/high>
- **Related detection rule:** `detections/sigma/...`

## 1. Triage (qualification)
- What triggered the alert? Which host, which user?
- Is the activity expected (admin task, scheduled job, known software)?

## 2. Investigation
- Queries to run in the SIEM
- Related events before/after (process tree, logons, network)

## 3. Decision
- True positive / false positive / benign true positive
- Criteria for each

## 4. Containment and remediation

## 5. Escalation
- When and to whom (customer contact, incident manager)

## 6. Documentation
- Ticket fields, evidence to attach, tuning suggestions
