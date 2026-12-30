# SOC Detection Rules, Alert Triage Playbooks & Incident Response Pack

![Sigma](https://img.shields.io/badge/detections-Sigma-blue) ![MITRE ATT&CK](https://img.shields.io/badge/mapped-MITRE%20ATT%26CK-red) ![Data](https://img.shields.io/badge/data-synthetic-green)

**Phase 9: SOC / Blue Team.** A small, complete example of how a SOC works: detect suspicious activity, triage the alert, contain the threat, and learn from the incident.

> All organisations, people, alerts and indicators here are **fictional**. The rules are a starting point and need baselining before production use.

## What this project shows

| Skill | Where to look |
|---|---|
| Detection engineering, including thresholds, tuning and blind spots | [`detections/`](detections/) |
| Alert triage, escalation and containment decisions | [`tier1-triage-sop.md`](playbooks/tier1-triage-sop.md) |
| Incident analysis, root cause and clear reporting | [`post-incident-report.md`](reports/post-incident-report.md) |
| Working with SIEM data, including false positives | [`sample_alerts.json`](data/sample_alerts.json) |

**Short on time?** Read the [executive summary](reports/post-incident-report.md#1-executive-summary) of the incident report, then one [detection rule](detections/ssh_brute_force.yml).

## Repository structure

```text
Phase-9-SOC-Blue-Team/
├── README.md
├── detections/
│   ├── ssh_brute_force.yml
│   ├── suspicious_encoded_powershell.yml
│   └── web_directory_enumeration_spike.yml
├── playbooks/
│   └── tier1-triage-sop.md
├── reports/
│   └── post-incident-report.md
└── data/
    └── sample_alerts.json
```

## MITRE ATT&CK coverage

### Detected by the rules

| Rule | Technique | Tactic | Level | Log source |
|---|---|---|---|---|
| [SSH Brute Force](detections/ssh_brute_force.yml) | T1110.001 Password Guessing<br>T1110.003 Password Spraying | Credential Access | Medium | Linux sshd |
| [Encoded PowerShell](detections/suspicious_encoded_powershell.yml) | T1059.001 PowerShell<br>T1027.010 Command Obfuscation | Execution<br>Defense Evasion* | High | Sysmon 1 or Security 4688 |
| [Web Directory Enumeration](detections/web_directory_enumeration_spike.yml) | T1595.003 Wordlist Scanning | Reconnaissance | Medium | Web server access logs |

### Analysed in the incident report, not covered by a rule here

T1566.002, T1557, T1539, T1078.004, T1564.008, T1114.002 and T1534.

\* Tactic names change between ATT&CK versions. Technique IDs are the stable reference.

## Using the detection rules

The rules use [Sigma](https://sigmahq.io), a vendor-neutral format that converts to many SIEM query languages.

**1. Install the converter**

```bash
pip install sigma-cli pysigma-backend-splunk pysigma-pipeline-sysmon
```

**2. Check the rules** (downloads current ATT&CK data to verify the tags)

```bash
sigma check detections/
```

**3. Convert to Splunk**

```bash
sigma convert -t splunk --without-pipeline detections/ssh_brute_force.yml
sigma convert -t splunk --without-pipeline detections/web_directory_enumeration_spike.yml
sigma convert -t splunk -p sysmon -p splunk_windows detections/suspicious_encoded_powershell.yml
```

The SSH rule becomes:

```text
"Failed password for"

| bin _time span=5m
| stats count as event_count by _time src_ip host

| search event_count >= 10
```

**4. Before you enable a rule**

- Add your own `index` and `sourcetype`. The SSH and web queries have none by default.
- Confirm that the grouping fields (`src_ip`, `c-ip`, `cs-host`) exist in your data.
- Run it over 14 to 30 days of history and adjust the threshold.
- Note that Splunk output uses fixed 5-minute blocks, so a burst split across two blocks can be missed. Schedule overlapping searches or use a sliding window if this matters.

Correlation support differs between SIEMs. If your converter rejects the SSH or web rule, convert the base rule and build the threshold in the SIEM.

## Using the playbook and sample data

The dataset has 12 alerts with a realistic mix: real attacks, false positives and one authorised test. Three of them belong to the incident in the report.

**1. List the alerts without the answers**

```bash
jq -r '.alerts[] | [.alert_id, .severity, .title] | @tsv' data/sample_alerts.json
```

**2. Open one and triage it with the [SOP](playbooks/tier1-triage-sop.md)**

```bash
jq '.alerts[] | select(.alert_id == "ALR-1004") | del(.triage_answer)' data/sample_alerts.json
```

**3. Compare your decision with the answer key**

```bash
jq '.alerts[] | select(.alert_id == "ALR-1004") | .triage_answer' data/sample_alerts.json
```

Good ones to start with:

- **ALR-1002** looks like routine brute force, until you check for a successful login.
- **ALR-1006** is suspicious and real, but authorised.
- **ALR-1010** is rated medium and is the most important alert in the set.

## Design decisions

- **Count distinct paths, not errors.** One broken link requested 500 times is not a scan.
- **Do not match "Invalid user" for SSH.** sshd logs it alongside the failed password, so attempts would be counted twice.
- **Filter on full path, never on file name alone.** Attackers can name a file anything.
- **List blind spots in every rule.** Knowing what a rule misses is as useful as knowing what it finds.

## Limitations and next steps

- The rules convert cleanly and were checked against the synthetic alerts, not against live traffic.
- Planned: a correlation for brute force followed by a successful login, a rule for suspicious inbox rules, and automatic rule checks on every commit.

## Author

**codersakib1** · [GitHub](https://github.com/codersakib1)
