# Playbook: PowerShell encoded command

- **MITRE ATT&CK:** T1059.001
- **Severity:** High
- **Rule:** `detections/sigma/windows/powershell_encoded_command.yml`

## 1. Triage
- Identify host, user and parent process (Office, browser, script engine = suspicious; admin tool = likely benign).
- Check whether the host is a server or workstation and whether the user is an administrator.

## 2. Investigation
- Decode the payload: `[System.Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('<base64>'))`
- Look for download cradles (`IEX`, `DownloadString`), obfuscation, connections to external IPs.
- Kibana (Sysmon): `event.code:1 AND process.parent.name:*` on the same host in the 10 minutes before and after.
- Check network connections (Sysmon event 3) and file creations (event 11) from the same process.
- Enrich external IPs/hashes: `python soar/enrich_alert.py --ip <ip>`

## 3. Decision
- **True positive:** decoded command downloads/executes unknown content, or runs from an unusual parent.
- **False positive:** documented deployment tool or admin script with a known signature/owner.

## 4. Containment
- Isolate host (EDR or network), kill the process tree, reset credentials used on the host.

## 5. Escalation
- Escalate to incident manager and customer contact for any true positive with external connections or persistence.

## 6. Documentation
- Attach decoded command, process tree, IOCs. Suggest allow-listing for confirmed false positives.
