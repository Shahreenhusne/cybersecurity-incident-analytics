# Phase 1: Business understanding and database architecture

Status: approved. Figures were confirmed when the data was loaded in Phase 2, described in [03_data_preparation.md](03_data_preparation.md).

## 1. Business scenario

**Larkfield Managed Security** is a fictional managed security provider. It monitors many client organisations from one 24x7 Security Operations Centre (SOC) and has promised each client response times in a contract.

The provider model was chosen because the real data covers thousands of anonymous organisations. Describing it as one company would misrepresent it.

Management has three problems:

1. **Too much noise.** Analysts spend time on alerts that turn out to be false or harmless, and nobody knows which detectors cause it.
2. **Contracts are at risk.** Clients pay for Gold, Silver or Bronze service, but SLA performance is not reported by contract level.
3. **Repeat incidents go unnoticed.** Tickets are closed one by one, so the same device can raise the same threat again without anyone linking them.

## 2. What is real and what is modelled

| Part of the project | Source | Status |
|---|---|---|
| Incidents, alerts, evidence, triage grades, MITRE technique links | Microsoft GUIDE | **Real**, anonymised by Microsoft |
| Technique names and hierarchy | MITRE ATT&CK | **Real** |
| Vulnerabilities | CISA Known Exploited Vulnerabilities (KEV) | **Real** |
| Severity, client tier, departments, asset details | This project | **Modelled** |
| Analysts, SLA targets, status changes, response times | This project | **Modelled** |
| Which asset has which vulnerability | This project | **Modelled** |

Every column in the database carries one of four tags: REAL, DERIVED, MODELLED or KEY. The view `core.v_column_provenance` lists them, and a test fails if any column has no tag.

**What this means for conclusions.** Findings about threats, detectors, false positives and repeat incidents describe real data. Findings about MTTR, SLA, backlog and analysts show the method on simulated data. They must never be quoted as facts about real companies. A link between vulnerabilities and incidents would only reflect our own simulation, so none will be claimed.

## 3. Scope

- **Incidents:** 41,085 from 63 clients, taken by choosing whole client organisations. Picking incidents at random would break up each client's history and hide repeat incidents.
- **Both GUIDE files are combined.** Microsoft split the data 70/30 for machine learning. Using one file would leave clients with missing incidents.
- **Period:** 3 to 16 June 2024, two full Monday to Sunday weeks. Incidents first seen outside it are excluded and logged.
- **Snapshot:** 17 June 2024 00:00 UTC. All "open", "backlog" and "breached" figures are measured at that moment.
- **Limit:** the chosen clients are a sample. Results describe them, not the whole dataset.

## 4. Stakeholders and business questions

| Stakeholder | Questions the project must answer | Data |
|---|---|---|
| Head of SOC | Is volume rising week on week? At which hours does it peak? | Real |
| Detection engineering lead | Which detectors create the most false positives? | Real |
| Threat intelligence lead | Which techniques dominate? Which indicators appear at more than one client? | Real |
| Client managers | Which clients have the most confirmed incidents? Is each contract level meeting its SLA? | Real and modelled |
| Shift leads | Where does time go between detection and closure? How is work shared? | Modelled |
| Vulnerability manager | Which exposed assets have old, exploited weaknesses still open? | Real CVEs, modelled links |

## 5. KPI definitions

"Confirmed" means `triage_grade = 'True Positive'`. SQL and DAX must return the same figure for each KPI.

| KPI | Definition | Rule that is easy to get wrong | Data |
|---|---|---|---|
| Incident volume | Count of incidents by `detected_at` | One incident can have many alerts, so never count after joining to alerts | Real |
| Incident growth | Week 2 against week 1, and each day against the same weekday a week earlier | Comparing a Sunday with a Saturday only shows the weekly pattern | Real |
| False positive rate | False positives / graded incidents | Ungraded incidents are left out, and their share is shown | Real |
| Recurrence rate | Confirmed incidents where the same asset and category had a confirmed incident 1 to 7 days earlier / confirmed incidents with a known asset | Measured in week 2 only, because week 1 has no full 7 days to look back on | Real |
| Severity distribution | Share of incidents by severity | Severity follows a stated rule, not a source field | Modelled |
| MTTD | Average of `detected_at - occurred_at`, confirmed only | Coverage is shown, since `occurred_at` can be unknown | Modelled |
| MTTA | Average of `acknowledged_at - detected_at` | Analyst-handled only | Modelled |
| MTTR | Average of `resolved_at - detected_at`, confirmed and analyst-handled | Playbooks close incidents in minutes and would flatter the average | Modelled |
| SLA compliance | Met / (met + breached), using the resolution target | Open incidents already past target count as breached. Open incidents still in time are left out | Modelled |
| SLA breaches | Resolved late, or open and past target | Counting only resolved incidents hides the worst cases | Modelled |
| Backlog | Detected by a point in time and not resolved by it | Never sum it across days | Modelled |

MTTD, MTTA and MTTR are shown with the median and 90th percentile, because a few long incidents can move an average.

## 6. Modelling rules

The workflow is simulated from the real incidents, not from random numbers alone.

| Modelled item | Driven by |
|---|---|
| Severity | Real threat category, number of alerts and whether a device is involved. The triage grade is not used, because a SOC sets severity before it knows the outcome |
| Handling mode | Many low and medium severity incidents with a single alert are closed by playbooks |
| Acknowledge and resolve times | A queue of real arrivals worked by the staff on shift, then severity, triage grade, client tier, night or weekend work and the analyst's own pace |
| Analysts | 150 fictional staff. 23,450 of the 41,085 incidents go to analysts and the rest are closed by playbooks |
| Asset vulnerabilities | Real KEV entries matched to the asset's platform, using only those published before the snapshot |

SLA targets (fictional), as acknowledge / contain / resolve:

| Severity | Gold | Silver | Bronze |
|---|---|---|---|
| Critical | 15 min / 2 h / 8 h | 30 min / 4 h / 12 h | 60 min / 6 h / 24 h |
| High | 30 min / 4 h / 24 h | 60 min / 8 h / 36 h | 2 h / 12 h / 48 h |
| Medium | 2 h / 12 h / 48 h | 4 h / 24 h / 72 h | 8 h / 36 h / 96 h |
| Low | 4 h / 24 h / 96 h | 8 h / 48 h / 120 h | 12 h / 72 h / 168 h |

The clock runs from detection and does not pause while a ticket is `Pending`. Pending time is reported separately.

## 7. Architecture

```mermaid
flowchart LR
    A1[Microsoft GUIDE] --> B[(raw schema<br/>text columns, no rules)]
    A2[MITRE ATT&CK] --> B
    A3[CISA KEV] --> B
    B --> C{Cleaning and<br/>validation SQL}
    C -->|rejected or repaired| E[(dq schema<br/>issue log)]
    C --> D[(core schema<br/>real incidents)]
    W[Python workflow model] --> D
    D --> F[(rpt schema<br/>star schema views)]
    F --> G[Power BI]
    D --> H[SQL analysis]
```

`raw` accepts dirty rows so they can be counted. `core` enforces the rules. `dq` records what was changed and why. `rpt` gives Power BI a star schema.

## 8. Data model

![Entity relationship diagram](images/er_diagram.png)

Column details and the source of each column are in [02_data_dictionary.md](02_data_dictionary.md).

| Your original table | Table in this design | One row is |
|---|---|---|
| Security incidents | security_incidents | One incident at one client |
| Incident events | incident_events | One handling step |
| Incident status history | incident_status_history | One status change |
| Assets | assets | One device at one client |
| Departments | departments | One business function |
| Threat categories | threat_categories | One GUIDE category |
| Security analysts | security_analysts | One SOC employee |
| SLA policies | sla_policies | One target for a client tier and severity |
| Threat intelligence records | threat_intelligence | One IP, URL or file seen in evidence |

| Added table | Why it is needed |
|---|---|
| organizations | The real data belongs to many clients |
| incident_alerts | One incident contains one or more alerts |
| alert_evidence | One alert contains many pieces of evidence, and links indicators and devices to incidents |
| attack_techniques, alert_techniques | One alert can involve several MITRE techniques |
| vulnerabilities, asset_vulnerabilities | The Asset and Vulnerability page needs them |

### Main relationships

| Parent | Child | Type | Optional? |
|---|---|---|---|
| organizations | assets, security_incidents | 1 to many | Required |
| departments | assets | 1 to many | Required |
| assets | security_incidents | 1 to many | Optional, some incidents have no device |
| threat_categories | security_incidents, incident_alerts | 1 to many | Required |
| sla_policies | security_incidents | 1 to many | Required |
| security_analysts | security_incidents | 1 to many | Optional |
| security_incidents | incident_alerts, incident_events, incident_status_history | 1 to many | Required |
| incident_alerts | alert_evidence | 1 to many | Required |
| incident_alerts / attack_techniques | alert_techniques | Many to many | Bridge |
| threat_intelligence | alert_evidence | 1 to many | Optional |
| assets / vulnerabilities | asset_vulnerabilities | Many to many | Bridge |
| attack_techniques, security_analysts | themselves | Hierarchy | Optional |

## 9. Design decisions

1. **An asset must belong to the same client as its incident.** A composite foreign key enforces it, so one client's data can never appear under another.
2. **SLA depends on client tier and severity.** This replaces the July 2025 policy change, which cannot be shown in two weeks of data.
3. **The MITRE hierarchy gives a real use for recursive CTEs.** Sub-technique T1078.004 rolls up to T1078. The analyst reporting line is a second case.
4. **Breach and recurrence are calculated, not stored.** An open incident can breach without its row changing.
5. **The incident category comes from its first alert.** All alert categories are kept, so the choice can be tested.
6. **An open ticket can already show a triage grade.** The grade is real and the closing time is modelled. Hiding the grade would discard real data.
7. **No department on the incident.** GUIDE has no departments, so the only honest route is through the asset. Incidents without a device show as "Unknown".
8. **No CVSS score.** The KEV list does not include one. Ransomware use and days open are used to set priority.
9. **Country codes are anonymised,** so the dashboard will have no map.
10. **Performance indexes come in the SQL phase,** each with before and after `EXPLAIN ANALYZE` results.

## 10. Data-quality work

GUIDE is real data, so no errors were planted in it. The checks measure and log:

- Exact duplicate evidence rows
- Incidents with no triage grade
- One incident with conflicting grades
- Timestamps outside the main window
- Technique IDs that MITRE has since renamed or withdrawn
- Mostly empty columns

Status errors were planted in 1.6% of the modelled workflow rows only. They are marked as planted in the log.

## 11. What changed because the data covers two weeks

| Original idea | Replacement |
|---|---|
| Month-on-month and year-on-year growth | Week on week, and same weekday a week earlier |
| Monthly cohorts | Daily detection cohorts: share resolved within 24, 48 and 72 hours |
| 30-day recurrence | 7-day recurrence |
| 3-month rolling average | 24-hour rolling average on hourly data |
| SLA before and after a policy change | SLA by contract tier |

## 12. Dashboard pages

| Page | Main tables | Main question |
|---|---|---|
| SOC Executive Overview | security_incidents, organizations, sla_policies | How busy are we, and are contracts being met? |
| Threat Intelligence Analysis | attack_techniques, threat_intelligence, incident_alerts | What is attacking clients, and which indicators are shared? |
| Incident Response Performance | incident_status_history, security_analysts | Where is time lost? |
| Asset and Vulnerability Analysis | assets, asset_vulnerabilities, vulnerabilities | What should be fixed first? |
| Incident Investigation | incident_alerts, alert_evidence, incident_events | What happened in this incident? (drill-through) |

## 13. Data sources and credit

| Source | Terms |
|---|---|
| Microsoft GUIDE: Freitas et al., *AI-Driven Guided Response for Security Operation Centers with Microsoft Copilot for Security*, 2024 | CDLA-Permissive-2.0 |
| CISA KEV | CC0, public domain |
| MITRE ATT&CK | Free to use with MITRE's copyright notice |

The 3.5 GB source files are not stored on GitHub. A 12 MB extract is included, so the database can be rebuilt without them.
