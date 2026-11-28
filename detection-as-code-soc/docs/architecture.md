# Architecture

```
 Kali (192.168.56.50) ──attacks──► Windows VM (192.168.56.30)
                                   Sysmon + Winlogbeat
                                          │ logs
                                          ▼
                                 Elastic VM (192.168.56.10)
                                 Elasticsearch + Kibana
                                          ▲
 Sigma rules ──CI──► converted queries ───┘
 Atomic Red Team ──► purple-team/run_tests.py ──► coverage layer
```

| VM | IP | RAM | Role |
|---|---|---|---|
| Elastic (Ubuntu Server) | 192.168.56.10 | 4 GB | SIEM |
| Windows 10/11 | 192.168.56.30 | 4 GB | Target, Sysmon, Winlogbeat |
| Kali | 192.168.56.50 | 2 GB | Attacker (later weeks) |

Network: each VM has a NAT adapter (downloads) and a host-only adapter (lab traffic).
Disconnect NAT during attack simulations if possible.
