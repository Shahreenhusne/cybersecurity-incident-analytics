# Phase 2: Data preparation

## Result

The database holds 41,085 real security incidents from 63 anonymous organisations, detected between 3 and 16 June 2024. All 16 load checks pass, and a rebuild with the same package versions gives identical data.

| Table | Rows | Source |
|---|---|---|
| security_incidents | 41,085 | Real rows, modelled workflow columns |
| incident_alerts | 63,789 | Real |
| alert_evidence | 384,524 | Real |
| threat_intelligence | 32,820 | Real |
| alert_techniques | 38,771 | Real |
| assets | 10,117 | Real devices, modelled details |
| attack_techniques | 867 | Real |
| vulnerabilities | 1,123 | Real |
| asset_vulnerabilities | 17,127 | Modelled links |
| incident_status_history | 177,421 | Modelled |
| incident_events | 77,409 | Modelled |
| security_analysts, departments, sla_policies | 150, 12, 12 | Modelled |

## Rebuild it

Needs PostgreSQL 14 or later and Python 3.12 or later. The `psql` command must be on your PATH. On Windows that is usually `C:\Program Files\PostgreSQL\16\bin`. Use a database that holds nothing else, because the scripts drop and recreate their schemas.

```
createdb soc_analytics
pip install -r requirements.txt
python scripts/run_pipeline.py
```

The pipeline also builds the reporting view and indexes used in Phase 3, and the star schema used by Power BI.

This uses the 12 MB extract in `data/extract/`. To recreate the extract, put these files in `data/source/` and run `python scripts/01_extract_sample.py`:

| File | From |
|---|---|
| GUIDE_Train.csv, GUIDE_Test.csv | kaggle.com/datasets/Microsoft/microsoft-security-incident-prediction |
| enterprise-attack.json | github.com/mitre/cti, folder `enterprise-attack` |
| kev.csv | github.com/cisagov/kev-data, `known_exploited_vulnerabilities.csv`, renamed |

CISA and MITRE update their files, so a new extract can differ slightly from this one.

## How clients were chosen

GUIDE has 1,033,998 incidents from 6,115 organisations. A client was eligible if, inside the two weeks, it had 200 to 2,000 incidents, activity on at least 12 days, and a named device in at least 10% of incidents. That left 229 clients. They were taken in a fixed pseudo-random order until 40,000 incidents were reached, which gave 63.

**What this means:** results describe medium-sized, active clients with device data. They do not describe every organisation in GUIDE. The device rule in particular makes device coverage higher here than in the full dataset.

## What was wrong with the real data

| Problem | Affected | Treatment |
|---|---|---|
| Missing values written as a number, for example device `153085` | 92.7% of evidence rows for device name | Set to NULL. Left alone, it would look like one huge device shared by every client |
| `DeviceId` empty where `DeviceName` is filled | Found while profiling the full files | `DeviceName` identifies assets |
| Exact duplicate rows | 43 of 658,114 | Removed with `ROW_NUMBER` |
| Incidents starting before the two weeks | 1,051 (2.5%) | Excluded |
| Incidents starting after the snapshot | 336 (0.8%) | Excluded |
| Incidents with no triage grade | 87 (0.2%) | Kept, left out of rates |
| Incidents with no device | 22,474 (54.7%) | Kept, asset pages state their coverage |
| Same alert attached to several incidents | 30.5% of alert IDs | Kept. Alert totals must count distinct client and alert ID |
| Alerts with no MITRE technique | 65.2% | Kept, technique charts state their coverage |
| Technique IDs not in the MITRE Enterprise list | 40 links | Rejected |
| Techniques MITRE has since withdrawn | 745 links | Kept and flagged |

**A trap worth knowing.** Comparing only the columns kept in the extract suggests 57,963 duplicates. The real number is 43. The other rows differ in columns that were dropped, such as the user account. Duplicates were therefore judged on a fingerprint of the full source row.

All counts are stored in `dq.issue_log`.

## How the workflow was modelled

1. **Severity** comes from the real category, the number of alerts, and whether a device is involved. It never uses the triage grade.
2. **Playbooks** close 17,635 simple incidents within minutes.
3. **Analysts** take the other 23,450 from one queue. Arrivals are real. The ticket with the nearest deadline goes first, and only staff on shift can take it. Waiting times therefore grow when real demand peaks.
4. **Work time** depends on severity, triage grade, client tier, night or weekend work and the analyst's own pace.
5. **An incident cannot be resolved before its last real alert.** Some critical incidents breach their SLA only because the real attack kept producing alerts.
6. **Everything stops at the snapshot.** Unfinished work becomes the backlog.

Workflow errors were planted in 651 incidents (1.6%): wrong status, resolved before detected, and missing resolution time. The cleaning SQL found all 651 with no false hits, and repaired them from the status history.

## First look at the numbers

Real data:

| Measure | Value |
|---|---|
| False positive rate | 26.5% of graded incidents |
| Confirmed incidents | 7,513 |
| Week 2 against week 1 | 19,950 against 21,135 (-5.6%) |
| Recurrence rate, week 2 | 22.5% (238 of 1,057 confirmed incidents with a device) |
| Noisiest detector | Detector 0: 82.8% of its 2,555 graded incidents are false positives. More than half of them come from one client |
| File hashes seen at more than one client | 220, one of them at 35 clients. Being shared does not make a file malicious: 27% of that file's incidents are confirmed |

The weekly drop should be read with care. Volume was already falling at the end of the second week, and GUIDE does not explain whether that reflects fewer attacks or how the data was collected.

Modelled data, which shows the method only:

| Measure | Value |
|---|---|
| SLA compliance, analyst-handled | 94.4% |
| SLA compliance, Gold / Silver / Bronze | 90.8% / 94.9% / 97.2% |
| MTTR, confirmed and analyst-handled | 47.8 hours average, 39.2 hours median |
| Open at the snapshot | 1,075 |

SLA compliance is reported for analyst-handled incidents. Including playbooks raises it to 96.8% and hides the difference between client tiers.
