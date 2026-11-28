# Sysmon

1. Download Sysmon from Microsoft Sysinternals.
2. Download a community config, e.g. SwiftOnSecurity `sysmonconfig-export.xml`
   (or Olaf Hartong's `sysmon-modular`). Do not commit third-party configs
   without checking their license.
3. Install (elevated PowerShell):

```powershell
.\Sysmon64.exe -accepteula -i sysmonconfig-export.xml
```

4. Update config later with `.\Sysmon64.exe -c sysmonconfig-export.xml`.
5. Verify in Event Viewer: Applications and Services Logs > Microsoft > Windows > Sysmon > Operational.

Event IDs used by this project: 1 (process creation), 10 (process access),
13 (registry value set).
