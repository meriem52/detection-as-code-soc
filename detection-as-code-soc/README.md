# Detection-as-Code SOC Lab

A mini-SOC lab where detection rules are written as code (Sigma), validated by automated tests,
mapped to MITRE ATT&CK, and measured with Atomic Red Team purple-team runs.

> Status: **Week 1** (see `docs/roadmap.md`). Replace `Mariem LOGTARI` in the rules and LICENSE.

## What this project demonstrates
- Telemetry pipeline: Windows + Sysmon -> Winlogbeat -> Elasticsearch/Kibana
- 13 Sigma rules (10 Windows, 3 AWS CloudTrail) mapped to MITRE ATT&CK
- CI/CD: rule quality tests, Sigma syntax check, conversion to Elasticsearch queries, coverage layer
- Purple team: Atomic Red Team runs evaluated automatically (detected / missed / delay)
- Response: playbooks, alert enrichment (AbuseIPDB, VirusTotal), incident report template

## Architecture
See `docs/architecture.md`.

## Repository layout
```
infra/          docker-compose for Elasticsearch + Kibana (lab only)
telemetry/      Winlogbeat config, Sysmon notes
detections/     Sigma rules (windows/, cloud/) and converted queries
tests/          pytest quality gate for rules
scripts/        ATT&CK Navigator layer generator
purple-team/    Atomic Red Team runner (PowerShell) and evaluator (Python)
soar/           alert enrichment script
playbooks/      alert handling procedures
reports/        incident report template
cloud/          AWS CloudTrail setup notes
docs/           architecture, standards, lessons learned, roadmap
```

## Quickstart

### 1. SIEM (Ubuntu VM, 4 GB RAM)
```bash
cd infra && docker compose up -d
# Kibana: http://192.168.56.10:5601   Elasticsearch: http://192.168.56.10:9200
```
Security is disabled in this compose file: lab only, never expose it.

### 2. Windows VM
1. Install Sysmon (`telemetry/sysmon/README.md`).
2. Install Winlogbeat **8.15.3** (same version as the stack) in `C:\Winlogbeat`, copy `telemetry/winlogbeat.yml` there.
3. In elevated PowerShell:
```powershell
.\winlogbeat.exe test config
.\winlogbeat.exe setup -e
.\install-service-winlogbeat.ps1
Start-Service winlogbeat
```
4. In Kibana Discover, create the data view `winlogbeat-*`, run `whoami` on Windows and search `process.name:whoami.exe`.

### 3. Rules and CI (your host machine)
```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
make install
make test      # rule quality tests
make check     # sigma syntax check
make convert   # Sigma -> Lucene queries
make layer     # ATT&CK coverage layer in docs/attack-navigator/layer.json
```
Load `layer.json` in https://mitre-attack.github.io/attack-navigator/ and add a screenshot to the README.

### 4. Purple team
1. On the Windows VM install Invoke-AtomicRedTeam (see header of `purple-team/run_atomics.ps1`).
2. Verify test numbers: `Invoke-AtomicTest T1059.001 -ShowDetailsBrief`, then edit `purple-team/atomics.json`.
3. Run `purple-team/run_atomics.ps1`, copy `atomic_runs.json` to `purple-team/results/`.
4. On the host: `make purple` -> `results.md` and `navigator-layer-purple.json`.

### 5. Enrichment
```bash
export ABUSEIPDB_KEY=... VT_KEY=...
python soar/enrich_alert.py --ip 203.0.113.10
```

## Results (fill in)
| Technique | Test | Detected | Notes / tuning |
|---|---|---|---|
| T1059.001 | Encoded PowerShell | | |

Coverage before tuning: _%  ->  after tuning: _%

![coverage](screenshots/navigator.png)

## Known limitations
- `purple-team/tests.yml` queries are written by hand and may need field-name adjustments; verify in Kibana Discover. A next step is generating them from the converted Sigma rules and evaluating real Kibana alerts.
- Atomic test numbers must be verified on your VM.
- Rules are `experimental`: tune them and record false positives in `docs/lessons-learned.md`.

## Safety
Run attack simulations only in the isolated lab. Never expose Elasticsearch/Kibana to the Internet.
Never commit passwords, API keys or cloud credentials.

## License
MIT
