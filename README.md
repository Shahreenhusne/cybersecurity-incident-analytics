# Cybersecurity Incident and Threat Intelligence Analytics

An end-to-end analysis of 41,085 real security incidents from 63 organisations, using PostgreSQL, advanced SQL, Power BI and DAX.

**Main result:** a rule learned from one week of data would have closed **53.7%** of the next week's incidents automatically, while missing **35 of 3,520** confirmed attacks (1.0%).

![Benefit and cost of the rule](docs/images/finding_noise_rule.png)

The full explanation is in [Project_Guide.pdf](Project_Guide.pdf).

![How data moves through the project](docs/images/pipeline.png)

## Data

| Source | Used for | Status |
|---|---|---|
| Microsoft GUIDE | Incidents, alerts, evidence, analyst decisions | Real, anonymised |
| MITRE ATT&CK | Attack technique names and hierarchy | Real |
| CISA Known Exploited Vulnerabilities | Software weaknesses | Real |
| Python queue simulation in this repository | Severity, client tiers, analysts, SLA targets, response times, asset details | Simulated |

No public dataset includes SOC staffing and response times, so that part is simulated from the real arrival times. Every database column is tagged as real, derived, modelled or key. MTTR, SLA and backlog results demonstrate the method and are not facts about real companies.

## PostgreSQL

- **Database:** 16 linked tables with primary keys, foreign keys, composite keys and check constraints
- **Layers:** `raw` (as received), `stg` (cleaned), `dq` (issue log), `core` (final tables), `rpt` (views for analysis and Power BI)
- **Cleaning:** hidden missing values, duplicates, out-of-period incidents and planted workflow errors, all logged
- **Validation:** 24 automatic checks on every load, plus a separate recalculation of eight headline queries in pandas

![Database diagram](docs/images/er_diagram.png)

### SQL used

| Area | Techniques |
|---|---|
| Joins | INNER, LEFT, FULL, CROSS, LATERAL and self joins |
| Window functions | ROW_NUMBER, RANK, DENSE_RANK, NTILE, LAG, LEAD, running totals, rolling averages |
| Query structure | Chained CTEs, recursive CTEs, correlated subqueries, EXISTS and NOT EXISTS |
| Aggregation | FILTER, GROUPING SETS, ROLLUP, percentiles, COUNT DISTINCT |
| Patterns | Cohort analysis, gaps and islands, Pareto analysis, out-of-sample test |
| Performance | Partial and composite indexes measured with EXPLAIN ANALYZE, materialized view |

All 38 queries, with their question, logic, output and interpretation: [docs/04_sql_analysis.md](docs/04_sql_analysis.md)

## Power BI

- **Model:** star schema with 7 dimensions, single-direction relationships, and one inactive date relationship
- **Measures:** 62 DAX measures, including MTTD, MTTR, SLA compliance, backlog, recurrence and week-on-week growth
- **DAX functions:** CALCULATE, KEEPFILTERS, REMOVEFILTERS, ALLSELECTED, USERELATIONSHIP, CROSSFILTER, SUMX, SUMMARIZE, TOPN, PERCENTILE.INC, SWITCH and others
- **Pages:** Executive Overview, Threat Intelligence, Incident Response, Assets and Vulnerabilities, Incident Investigation
- **Features:** synchronised slicers, drill-through, tooltip page, bookmarks, conditional formatting, dynamic titles
- **Format:** Power BI project (PBIP), so every change is visible in Git

![Overview page](docs/images/preview_1_overview.png)

![Threat intelligence page](docs/images/preview_2_threats.png)

These two images are layout previews drawn in Python from the project database, not Power BI screenshots. Measures, setup and a table for checking the numbers: [docs/05_power_bi_and_dax.md](docs/05_power_bi_and_dax.md)

## Findings from the real data

| Finding | Recommendation |
|---|---|
| 152 detector and client pairs produced only noise | Close their incidents automatically and check a sample every week |
| The same detector can be useless at one client and useful at another | Tune detectors per client |
| The busiest 10% of devices cause half of device incidents, but only 7.4% of those are confirmed | Do not rank devices by number of incidents |
| 22.5% of confirmed incidents repeat on the same device within a week | Check that the threat is gone before closing |
| 7 of 63 clients produce half of all confirmed incidents | Start security reviews there |

The data covers 3 to 16 June 2024 and medium-sized, active clients, so it does not show long-term trends.

## Run it

Needs PostgreSQL 14 or later and Python 3.12 or later. Use an empty database, because the scripts recreate their schemas.

```
createdb soc_analytics
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python scripts/run_pipeline.py
```

The data sample is included, so nothing else has to be downloaded. Then open `powerbi/SOC Analytics.pbip` in Power BI Desktop (Windows) and press Refresh.

## Folders

| Folder | Contents |
|---|---|
| `sql` | Numbered database scripts, and the 38 queries in `sql/analysis` |
| `scripts` | Sampling, workflow simulation and the pipeline runner |
| `powerbi` | Power BI model and report |
| `data/extract` | 12 MB sample needed to rebuild the database |
| `docs` | Design, data dictionary, data preparation, SQL analysis, Power BI guide, diagrams |
| `tests` | Independent check of results and index benchmark |

## Credits

- Freitas et al., *AI-Driven Guided Response for Security Operation Centers with Microsoft Copilot for Security*, 2024. GUIDE dataset, CDLA-Permissive-2.0.
- CISA Known Exploited Vulnerabilities catalogue, CC0.
- © The MITRE Corporation. ATT&CK is reproduced with permission of The MITRE Corporation.
