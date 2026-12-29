# Phase 3: SQL analysis

38 business questions answered in PostgreSQL. The outputs are produced by `scripts/build_sql_document.py`, which runs each query and writes its result here.

Every query is marked **Real** or **Modelled**. Real results describe the 63 GUIDE clients in the sample. Modelled results come from the simulated workflow and only demonstrate the method.

## Main findings from real data

1. **Most of the workload could be removed safely (Q38).** Rules learned in week 1 would have closed 53.7% of week 2 incidents and missed 35 of 3,520 confirmed ones (1.0%).
2. **Noise is local (Q10).** The same detector can be useless at one client and valuable at another, so it must be tuned per client.
3. **The loudest devices matter least (Q29, Q30).** The top 10% of devices create half of all device incidents, and only 7.4% of those are confirmed. The eight largest waves, 1,943 incidents, contain no confirmed incident.
4. **Risk is concentrated (Q04).** Seven of 63 clients produce half of all confirmed incidents.
5. **More than one in five confirmed incidents comes back (Q28).** 22.5% repeat the same threat on the same device within a week.
6. **Shared does not mean malicious (Q13).** The most widespread file appears at 35 clients, but only 27% of its incidents are confirmed.

## Where each SQL technique is used

| Technique | Queries |
|---|---|
| Multiple joins | Q11, Q12, Q13, Q14, Q31, Q35 |
| Chained CTEs | Q03, Q12, Q14, Q29, Q38 |
| Recursive CTE | Q11 (MITRE hierarchy), Q25 (reporting line) |
| ROW_NUMBER, RANK, DENSE_RANK, NTILE | Q07, Q14, Q26 / Q04, Q15, Q24 / Q09, Q32 / Q30 |
| LAG and LEAD | Q01, Q16, Q29 / Q14, Q19, Q22 |
| Running total | Q01, Q04, Q20 |
| Rolling average | Q03 |
| Conditional aggregation | Q02, Q05, Q08, Q23 and most others |
| Cohort analysis | Q21, Q33 |
| Self join | Q12, Q15, Q28 |
| Subqueries, EXISTS, NOT EXISTS | Q09, Q27, Q28, Q38 |
| GROUPING SETS and ROLLUP | Q06, Q28 |
| Gaps and islands | Q29 |
| Percentiles | Q05, Q14, Q18, Q23 |
| Out-of-sample test | Q37, Q38 |

## Indexing and optimization

Each index was timed with `EXPLAIN (ANALYZE, BUFFERS)`, as the median of 9 runs on PostgreSQL 16 with data in memory. Timings vary by computer. The page counts vary much less, so they are the better evidence. Run `python tests/benchmark_indexes.py` to repeat the test.

| Index | Task | Before (ms) | After (ms) | Faster | Pages read before / after | Used? |
|---|---|---|---|---|---|---|
| ix_evidence_alert | Evidence of one incident (drill-through page) | 32.65 | 0.13 | 247x | 3,941 / 10 | Yes |
| ix_evidence_intel | Every sighting of one indicator | 17.78 | 0.08 | 220x | 3,823 / 3 | Yes |
| ix_events_incident | Handling steps of one incident | 3.63 | 0.08 | 48x | 791 / 7 | Yes |
| ix_alerts_detector | All alerts of one rare detector | 3.60 | 0.09 | 42x | 597 / 3 | Yes |
| ix_incidents_org_time | One client, one day | 1.36 | 0.12 | 12x | 638 / 4 | Yes |
| ix_incidents_open | Open high severity work list | 4.68 | 0.13 | 35x | 786 / 28 | Yes |
| ix_incidents_recurrence | Recurrence check for all confirmed incidents | 9.45 | 1.87 | 5x | 1,566 / 26 | Yes |
| (rejected) severity | All low severity incidents (60% of the table) | 10.31 | 7.74 | 1.3x | 783 / 783 | No |

**Why these designs were chosen**

- **Foreign keys first.** PostgreSQL does not index them. Opening one incident meant reading the whole evidence table.
- **Partial indexes.** `ix_incidents_open` covers only the 1,075 open incidents. It stays small, and is exactly what the work list reads.
- **Column order.** `ix_incidents_org_time` puts the client first because it is matched exactly, then the date because it is a range.
- **`VACUUM` after loading.** It lets PostgreSQL answer some queries from the index alone. Without it, the recurrence check read 1,450 pages instead of 26.
- **A rejected index.** Low severity is 60% of the table. PostgreSQL ignored the index because reading the whole table is cheaper. The page count did not change, so the small time difference is only measurement noise.

**Query rewrite (Q17).** The first version ran three correlated `EXISTS` checks for each incident. Reducing evidence to one row per incident before joining gave the same result in 195 ms instead of 534 ms, reading 4,535 pages instead of 13,378.

## How the results were checked

`tests/crosscheck_headlines.py` recalculates Q01, Q04, Q06, Q09, Q20, Q28, Q37 and Q38 in pandas from the source extract, without the database. All eight match.

## Executive overview

File: `sql/analysis/01_executive_overview.sql`

### Q01. Daily volume and growth

**Business question:** Is incident volume growing, once the weekly pattern is removed?

**SQL logic:** LAG(…, 7) compares each day with the same weekday a week earlier. Comparing with the day before would mostly show the weekend dip.

**Uses:** LAG, running total, window ORDER BY. **Data:** Real.

| detected_on | weekday | incidents | same_day_last_week | growth_pct | running_total |
|---|---|---:|---:|---:|---:|
| 2024-06-03 | Mon | 4140 |  |  | 4140 |
| 2024-06-04 | Tue | 4375 |  |  | 8515 |
| 2024-06-05 | Wed | 3402 |  |  | 11917 |
| 2024-06-06 | Thu | 3493 |  |  | 15410 |
| 2024-06-07 | Fri | 2930 |  |  | 18340 |
| 2024-06-08 | Sat | 1300 |  |  | 19640 |
| 2024-06-09 | Sun | 1495 |  |  | 21135 |
| 2024-06-10 | Mon | 3594 | 4140 | -13.2 | 24729 |
| 2024-06-11 | Tue | 3776 | 4375 | -13.7 | 28505 |
| 2024-06-12 | Wed | 3874 | 3402 | 13.9 | 32379 |
| 2024-06-13 | Thu | 4214 | 3493 | 20.6 | 36593 |
| 2024-06-14 | Fri | 2602 | 2930 | -11.2 | 39195 |
| 2024-06-15 | Sat | 972 | 1300 | -25.2 | 40167 |
| 2024-06-16 | Sun | 918 | 1495 | -38.6 | 41085 |

**What it means:** No steady growth. Week 2 was lower on Monday and Tuesday, higher on Wednesday (+13.9%) and Thursday (+20.6%), then lower again. The last weekend fell sharply. GUIDE does not say how incidents were collected, so the late fall may not mean fewer attacks.

<details><summary>Show the SQL</summary>

```sql
SELECT detected_on, to_char(detected_on, 'Dy') AS weekday, incidents,
       LAG(incidents, 7) OVER w AS same_day_last_week,
       round(100.0 * (incidents - LAG(incidents, 7) OVER w) / LAG(incidents, 7) OVER w, 1) AS growth_pct,
       SUM(incidents) OVER w AS running_total
FROM (SELECT detected_on, count(*) AS incidents FROM rpt.v_incident GROUP BY detected_on) d
WINDOW w AS (ORDER BY detected_on)
ORDER BY detected_on;
```

</details>

### Q02. Demand by shift, weekday against weekend

**Business question:** When do incidents arrive, and how different are weekends?

**SQL logic:** Counts are divided by the number of weekdays (10) and weekend days (4), because the raw totals are not comparable.

**Uses:** Conditional aggregation (FILTER), CASE bands. **Data:** Real.

| shift_utc | per_weekday | per_weekend_day | weekday_confirmed_pct | weekend_confirmed_pct |
|---|---:|---:|---:|---:|
| 1 Night 00-08 | 766 | 434 | 19.6 | 29.1 |
| 2 Day 08-16 | 1358 | 282 | 16.0 | 30.1 |
| 3 Evening 16-24 | 1516 | 456 | 16.9 | 24.4 |

**What it means:** Weekday evenings (UTC) bring 1,516 incidents a day, twice the night level. Weekends are much quieter, but a larger share of their incidents is confirmed: 24 to 30% against 16 to 20% on weekdays. Weekend cover should not be cut in line with volume.

<details><summary>Show the SQL</summary>

```sql
SELECT CASE WHEN h < 8 THEN '1 Night 00-08' WHEN h < 16 THEN '2 Day 08-16' ELSE '3 Evening 16-24' END AS shift_utc,
       round(count(*) FILTER (WHERE dow < 6) / 10.0) AS per_weekday,
       round(count(*) FILTER (WHERE dow >= 6) / 4.0) AS per_weekend_day,
       round(100.0 * count(*) FILTER (WHERE is_confirmed AND dow < 6)  / count(triage_grade) FILTER (WHERE dow < 6), 1)  AS weekday_confirmed_pct,
       round(100.0 * count(*) FILTER (WHERE is_confirmed AND dow >= 6) / count(triage_grade) FILTER (WHERE dow >= 6), 1) AS weekend_confirmed_pct
FROM (SELECT *, EXTRACT(hour FROM detected_at) AS h, EXTRACT(isodow FROM detected_at) AS dow FROM rpt.v_incident) x
GROUP BY 1 ORDER BY 1;
```

</details>

### Q03. Sudden bursts at a single client

**Business question:** Which clients had an hour far above their own normal level?

**SQL logic:** A grid of every client and every hour is built first, so quiet hours count as zero. Each hour is compared with that client's average over the previous 24 hours, excluding itself. Bursts of fewer than 25 incidents are ignored.

**Uses:** generate_series, CROSS JOIN grid, rolling average (ROWS BETWEEN), chained CTEs. **Data:** Real.

| organization_name | hour_utc | incidents | normal_per_hour | times_normal | confirmed_pct |
|---|---|---:|---:|---:|---:|
| Client 0005 | Tue 04 Jun 16:00 | 60 | 9.5 | 6 | 0 |
| Client 0005 | Tue 04 Jun 15:00 | 58 | 7.5 | 8 | 0 |
| Client 0005 | Tue 04 Jun 14:00 | 34 | 6.6 | 5 | 0 |
| Client 0021 | Wed 12 Jun 14:00 | 32 | 5.6 | 6 | 0 |
| Client 0021 | Wed 12 Jun 12:00 | 28 | 3.7 | 8 | 11 |
| Client 0005 | Tue 04 Jun 11:00 | 26 | 4.4 | 6 | 0 |
| Client 0019 | Tue 04 Jun 15:00 | 26 | 4.9 | 5 | 0 |

**What it means:** All seven bursts come from three clients, and almost none of the incidents were confirmed. Sudden volume is a better sign of a noisy tool than of an attack.

<details><summary>Show the SQL</summary>

```sql
WITH grid AS (
    SELECT o.organization_id, o.organization_name, g AS hour_at
    FROM core.organizations o CROSS JOIN stg.period p
    CROSS JOIN LATERAL generate_series(p.window_start, p.snapshot_at - interval '1 hour', interval '1 hour') g
), counts AS (
    SELECT organization_id, date_trunc('hour', detected_at) AS hour_at, count(*) AS n, count(*) FILTER (WHERE is_confirmed) AS confirmed
    FROM rpt.v_incident GROUP BY 1, 2
), hourly AS (
    SELECT g.*, coalesce(c.n, 0) AS n, coalesce(c.confirmed, 0) AS confirmed FROM grid g LEFT JOIN counts c USING (organization_id, hour_at)
), rolling AS (
    SELECT *, AVG(n) OVER w AS prev_24h, count(*) OVER w AS hours_available
    FROM hourly WINDOW w AS (PARTITION BY organization_id ORDER BY hour_at ROWS BETWEEN 24 PRECEDING AND 1 PRECEDING)
)
SELECT organization_name, to_char(hour_at, 'Dy DD Mon HH24:MI') AS hour_utc, n AS incidents, round(prev_24h, 1) AS normal_per_hour,
       round(n / NULLIF(prev_24h, 0)) AS times_normal, round(100.0 * confirmed / n) AS confirmed_pct
FROM rolling WHERE hours_available = 24 AND n >= 25 AND n > 5 * prev_24h
ORDER BY n DESC, organization_name LIMIT 8;
```

</details>

### Q04. Client concentration (Pareto)

**Business question:** How many clients produce most of the confirmed incidents?

**SQL logic:** Clients are ranked by confirmed incidents and a running share is built. The output shows how many clients are needed to reach each level.

**Uses:** RANK, LAG, running total, share of total, chained CTEs. **Data:** Real.

| level_pct | clients_needed | pct_of_clients |
|---:|---:|---:|
| 25 | 3 | 4.8 |
| 50 | 7 | 11.1 |
| 80 | 16 | 25.4 |
| 95 | 29 | 46.0 |

**What it means:** Seven of 63 clients (11%) produce half of all confirmed incidents, and 16 produce 80%. Security reviews should start with those clients.

<details><summary>Show the SQL</summary>

```sql
WITH client AS (
    SELECT organization_name, count(*) FILTER (WHERE is_confirmed) AS confirmed FROM rpt.v_incident GROUP BY 1
), ranked AS (
    SELECT *, RANK() OVER (ORDER BY confirmed DESC) AS client_rank,
           SUM(confirmed) OVER (ORDER BY confirmed DESC, organization_name) / SUM(confirmed) OVER () AS running_share
    FROM client
)
SELECT level_pct, count(*) FILTER (WHERE before_me < level_pct / 100.0) AS clients_needed,
       round(100.0 * count(*) FILTER (WHERE before_me < level_pct / 100.0) / count(*), 1) AS pct_of_clients
FROM (SELECT *, LAG(running_share, 1, 0) OVER (ORDER BY confirmed DESC, organization_name) AS before_me FROM ranked) r
CROSS JOIN (VALUES (25), (50), (80), (95)) AS l(level_pct)
GROUP BY level_pct ORDER BY level_pct;
```

</details>

### Q05. Weekly KPI scorecard

**Business question:** How did the headline KPIs move between the two weeks?

**SQL logic:** Each KPI is calculated once per week and then turned from columns into rows. The resolution KPI uses only incidents detected at least 72 hours before their week ended. Otherwise week 2 would include incidents that have not had 72 hours yet.

**Uses:** Conditional aggregation, ordered-set aggregate, columns to rows with LATERAL VALUES. **Data:** Real and modelled.

| kpi | data | week_1 | week_2 | change |
|---|---|---:|---:|---:|
| Incidents | Real | 21135.0 | 19950.0 | -1185.0 |
| Confirmed % | Real | 18.9 | 17.7 | -1.2 |
| False positive % | Real | 26.6 | 26.4 | -0.2 |
| Median minutes to acknowledge | Modelled | 94.6 | 48.6 | -46.0 |
| Analyst incidents resolved within 72 h % | Modelled | 89.9 | 92.0 | 2.1 |

**What it means:** Quality barely moved: the confirmed and false positive rates changed by 1.2 points or less. In the simulation, pick-up time halved because the queue of 4 and 5 June did not return.

<details><summary>Show the SQL</summary>

```sql
WITH base AS (
    SELECT *, detected_at < window_start + week_no * interval '7 days' - interval '72 hours' AS had_72h FROM rpt.v_incident
), k AS (
    SELECT week_no, count(*)::numeric AS volume,
           100.0 * count(*) FILTER (WHERE is_confirmed) / count(triage_grade) AS confirmed_pct,
           100.0 * count(*) FILTER (WHERE is_false_positive) / count(triage_grade) AS fp_pct,
           percentile_cont(0.5) WITHIN GROUP (ORDER BY ack_minutes) AS median_ack,
           100.0 * count(*) FILTER (WHERE handling_mode = 'Analyst' AND had_72h AND resolve_hours <= 72)
                 / count(*) FILTER (WHERE handling_mode = 'Analyst' AND had_72h) AS resolved_72h_pct
    FROM base GROUP BY week_no
)
SELECT m.kpi, m.data,
       round(max(m.val) FILTER (WHERE week_no = 1), 1) AS week_1, round(max(m.val) FILTER (WHERE week_no = 2), 1) AS week_2,
       round(max(m.val) FILTER (WHERE week_no = 2), 1) - round(max(m.val) FILTER (WHERE week_no = 1), 1) AS change
FROM k CROSS JOIN LATERAL (VALUES
    (1, 'Incidents', 'Real', volume), (2, 'Confirmed %', 'Real', confirmed_pct), (3, 'False positive %', 'Real', fp_pct),
    (4, 'Median minutes to acknowledge', 'Modelled', median_ack::numeric), (5, 'Analyst incidents resolved within 72 h %', 'Modelled', resolved_72h_pct)
) m(ord, kpi, data, val)
GROUP BY m.ord, m.kpi, m.data ORDER BY m.ord;
```

</details>

### Q06. SLA compliance by contract tier and severity

**Business question:** Which contracts are most at risk?

**SQL logic:** sla_met is TRUE, FALSE or NULL. NULL means open and still in time, and is left out of both sides. GROUPING SETS adds the subtotals in one pass. Playbook incidents are excluded because they close in minutes.

**Uses:** GROUPING SETS, GROUPING(), three-state logic. **Data:** Modelled.

| tier | severity | judged | breached | compliance_pct |
|---|---|---:|---:|---:|
| Gold | Critical | 91 | 86 | 5.5 |
| Gold | High | 488 | 95 | 80.5 |
| Gold | Medium | 4018 | 380 | 90.5 |
| Gold | Low | 2610 | 102 | 96.1 |
| Gold | All severities | 7207 | 663 | 90.8 |
| Silver | Critical | 233 | 84 | 63.9 |
| Silver | High | 1181 | 85 | 92.8 |
| Silver | Medium | 3553 | 143 | 96.0 |
| Silver | Low | 2603 | 74 | 97.2 |
| Silver | All severities | 7570 | 386 | 94.9 |
| Bronze | Critical | 111 | 35 | 68.5 |
| Bronze | High | 974 | 69 | 92.9 |
| Bronze | Medium | 3258 | 74 | 97.7 |
| Bronze | Low | 3351 | 39 | 98.8 |
| Bronze | All severities | 7694 | 217 | 97.2 |
| All tiers | Critical | 435 | 205 | 52.9 |
| All tiers | High | 2643 | 249 | 90.6 |
| All tiers | Medium | 10829 | 597 | 94.5 |
| All tiers | Low | 8564 | 215 | 97.5 |
| All tiers | All severities | 22471 | 1266 | 94.4 |

**What it means:** Simulated result. Critical incidents meet their SLA only 52.9% of the time, and for Gold clients just 5.5%. Gold compliance is lowest overall because its targets are the tightest. Query 22 shows why critical cases breach.

<details><summary>Show the SQL</summary>

```sql
SELECT CASE WHEN GROUPING(service_tier) = 1 THEN 'All tiers' ELSE service_tier END AS tier,
       CASE WHEN GROUPING(severity) = 1 THEN 'All severities' ELSE severity END AS severity,
       count(sla_met) AS judged, count(*) FILTER (WHERE NOT sla_met) AS breached,
       round(100.0 * count(*) FILTER (WHERE sla_met) / count(sla_met), 1) AS compliance_pct
FROM rpt.v_incident WHERE handling_mode = 'Analyst'
GROUP BY GROUPING SETS ((service_tier, severity), (service_tier), (severity), ())
ORDER BY GROUPING(service_tier), CASE service_tier WHEN 'Gold' THEN 1 WHEN 'Silver' THEN 2 ELSE 3 END,
         GROUPING(severity), min(severity_rank);
```

</details>

### Q07. What each client is mainly attacked with

**Business question:** Do clients share one main threat, or does each need its own plan?

**SQL logic:** ROW_NUMBER picks the most frequent confirmed category per client. The outer query counts how many clients share each main threat.

**Uses:** ROW_NUMBER, top-1 per group, aggregate of an aggregate. **Data:** Real.

| main_threat | clients | avg_share_of_client_pct |
|---|---:|---:|
| InitialAccess | 26 | 81 |
| SuspiciousActivity | 10 | 63 |
| CommandAndControl | 5 | 78 |
| CredentialAccess | 4 | 88 |
| DefenseEvasion | 4 | 41 |
| Exfiltration | 2 | 82 |
| Malware | 2 | 48 |
| Discovery | 1 | 33 |
| Impact | 1 | 75 |

**What it means:** Initial access is the main confirmed threat for 26 of 63 clients, and makes up 81% of their confirmed incidents on average. One shared phishing and access defence would help the most clients. Eight clients had no confirmed incident.

<details><summary>Show the SQL</summary>

```sql
WITH per_client AS (
    SELECT organization_id, category_name, count(*) AS n, SUM(count(*)) OVER (PARTITION BY organization_id) AS client_total,
           ROW_NUMBER() OVER (PARTITION BY organization_id ORDER BY count(*) DESC, category_name) AS rn
    FROM rpt.v_incident WHERE is_confirmed GROUP BY 1, 2
)
SELECT category_name AS main_threat, count(*) AS clients, round(avg(100.0 * n / client_total)) AS avg_share_of_client_pct
FROM per_client WHERE rn = 1 GROUP BY 1 ORDER BY clients DESC, 1;
```

</details>


## Threat intelligence

File: `sql/analysis/02_threat_intelligence.sql`

### Q08. Quality of each threat category

**Business question:** Which threat categories are mostly real, and which mostly waste time?

**SQL logic:** Rates use graded incidents only. Categories under 100 graded incidents are dropped because their rates are unstable.

**Uses:** Conditional aggregation, RANK, HAVING. **Data:** Real.

| category_name | graded | confirmed_pct | false_positive_pct | confirmed_rank |
|---|---:|---:|---:|---:|
| Ransomware | 132 | 92.4 | 6.8 | 1 |
| Impact | 480 | 41.3 | 4.8 | 2 |
| InitialAccess | 13703 | 27.6 | 31.9 | 3 |
| DefenseEvasion | 669 | 26.0 | 47.4 | 4 |
| SuspiciousActivity | 5704 | 25.2 | 18.1 | 5 |
| Malware | 1610 | 18.0 | 8.9 | 6 |
| Execution | 1289 | 15.0 | 28.9 | 7 |
| CommandAndControl | 6384 | 11.9 | 21.3 | 8 |
| CredentialAccess | 1866 | 8.9 | 43.5 | 9 |
| Discovery | 954 | 7.9 | 12.3 | 10 |
| Collection | 217 | 6.9 | 45.2 | 11 |
| Persistence | 528 | 6.6 | 44.7 | 12 |
| LateralMovement | 410 | 4.9 | 8.0 | 13 |
| Exfiltration | 5505 | 3.4 | 34.6 | 14 |
| UnwantedSoftware | 1451 | 3.3 | 2.5 | 15 |

**What it means:** 92.4% of ransomware incidents are confirmed, so they deserve immediate attention. Only 3.4% of exfiltration incidents are, although it is a large category. Its rules need tuning more than its analysts need speed.

<details><summary>Show the SQL</summary>

```sql
SELECT category_name, count(triage_grade) AS graded,
       round(100.0 * count(*) FILTER (WHERE is_confirmed) / count(triage_grade), 1) AS confirmed_pct,
       round(100.0 * count(*) FILTER (WHERE is_false_positive) / count(triage_grade), 1) AS false_positive_pct,
       RANK() OVER (ORDER BY 1.0 * count(*) FILTER (WHERE is_confirmed) / count(triage_grade) DESC) AS confirmed_rank
FROM rpt.v_incident GROUP BY 1 HAVING count(triage_grade) >= 100 ORDER BY confirmed_rank;
```

</details>

### Q09. Detectors that create the most false positives

**Business question:** Which detectors should be tuned first?

**SQL logic:** An incident with ten alerts from one detector must count once, so incident and detector pairs are made distinct first. The share is of all false positive incidents. Shares can overlap, because an incident may involve several detectors.

**Uses:** DISTINCT to control grain, DENSE_RANK, scalar subquery. **Data:** Real.

| noise_rank | detector_id | incidents | clients | false_positives | false_positive_pct | share_of_all_fp_pct |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 0 | 2555 | 41 | 2116 | 82.8 | 19.5 |
| 2 | 2 | 6193 | 35 | 1163 | 18.8 | 10.7 |
| 3 | 173 | 585 | 1 | 585 | 100.0 | 5.4 |
| 3 | 192 | 585 | 1 | 585 | 100.0 | 5.4 |
| 4 | 25 | 1331 | 29 | 453 | 34.0 | 4.2 |
| 5 | 5 | 1596 | 25 | 449 | 28.1 | 4.1 |
| 6 | 328 | 431 | 1 | 431 | 100.0 | 4.0 |
| 7 | 6 | 1870 | 32 | 341 | 18.2 | 3.1 |
| 8 | 3 | 1868 | 33 | 305 | 16.3 | 2.8 |
| 9 | 4 | 370 | 14 | 281 | 75.9 | 2.6 |

**What it means:** Detector 0 alone is involved in 19.5% of all false positive incidents. Detectors 173, 192 and 328 were wrong every time, but each runs at a single client.

<details><summary>Show the SQL</summary>

```sql
WITH pairs AS (
    SELECT DISTINCT a.detector_id, v.incident_id, v.organization_id, v.is_false_positive
    FROM core.incident_alerts a JOIN rpt.v_incident v USING (incident_id) WHERE v.triage_grade IS NOT NULL
)
SELECT DENSE_RANK() OVER (ORDER BY count(*) FILTER (WHERE is_false_positive) DESC) AS noise_rank,
       detector_id, count(*) AS incidents, count(DISTINCT organization_id) AS clients,
       count(*) FILTER (WHERE is_false_positive) AS false_positives,
       round(100.0 * count(*) FILTER (WHERE is_false_positive) / count(*), 1) AS false_positive_pct,
       round(100.0 * count(*) FILTER (WHERE is_false_positive)
             / (SELECT count(*) FROM rpt.v_incident WHERE is_false_positive), 1) AS share_of_all_fp_pct
FROM pairs GROUP BY detector_id ORDER BY noise_rank, detector_id LIMIT 10;
```

</details>

### Q10. Is a noisy detector noisy everywhere?

**Business question:** Should a detector be tuned for all clients or only for some?

**SQL logic:** The false positive rate is calculated per client for the noisiest detectors, using clients with at least 20 incidents. Counting clients above 80% and below 20% shows whether the problem is global or local.

**Uses:** Chained CTEs, two-level aggregation, HAVING. **Data:** Real.

| detector_id | false_positives | clients_tested | clients_mostly_false | clients_mostly_useful | lowest_pct | highest_pct |
|---:|---:|---:|---:|---:|---:|---:|
| 0 | 2116 | 15 | 8 | 3 | 0 | 100 |
| 2 | 1163 | 18 | 3 | 14 | 0 | 100 |
| 173 | 585 | 1 | 1 | 0 | 100 | 100 |
| 192 | 585 | 1 | 1 | 0 | 100 | 100 |
| 25 | 453 | 17 | 2 | 11 | 0 | 86 |
| 5 | 449 | 14 | 3 | 7 | 0 | 92 |
| 328 | 431 | 1 | 1 | 0 | 100 | 100 |
| 6 | 341 | 18 | 1 | 12 | 0 | 100 |

**What it means:** Noise is mostly local. Detector 0 is mostly false at 8 of 15 clients but mostly useful at 3. Detector 2 is mostly useful at 14 of 18. Switching a detector off everywhere would lose real detections, so tuning must be done per client.

<details><summary>Show the SQL</summary>

```sql
WITH pairs AS (
    SELECT DISTINCT a.detector_id, v.incident_id, v.organization_id, v.is_false_positive::int AS fp
    FROM core.incident_alerts a JOIN rpt.v_incident v USING (incident_id) WHERE v.triage_grade IS NOT NULL
), per_client AS (
    SELECT detector_id, organization_id, count(*) AS n, 100.0 * avg(fp) AS fp_pct FROM pairs GROUP BY 1, 2 HAVING count(*) >= 20
), noisiest AS (
    SELECT detector_id, sum(fp) AS fps FROM pairs GROUP BY 1 ORDER BY 2 DESC LIMIT 8
)
SELECT detector_id, n.fps AS false_positives, count(*) AS clients_tested,
       count(*) FILTER (WHERE fp_pct >= 80) AS clients_mostly_false,
       count(*) FILTER (WHERE fp_pct <= 20) AS clients_mostly_useful,
       round(min(fp_pct)) AS lowest_pct, round(max(fp_pct)) AS highest_pct
FROM per_client JOIN noisiest n USING (detector_id) GROUP BY detector_id, n.fps ORDER BY n.fps DESC;
```

</details>

### Q11. MITRE techniques rolled up to their parent

**Business question:** Which attack techniques dominate confirmed incidents?

**SQL logic:** The recursive CTE walks from each parent technique down to its sub-techniques, carrying the parent ID. An incident tagged with both T1078 and T1078.004 is counted once for T1078.

**Uses:** Recursive CTE, multiple joins, COUNT DISTINCT. **Data:** Real.

| technique | technique_name | primary_tactic | confirmed_incidents | sub_techniques_seen | pct_of_tagged |
|---|---|---|---:|---:|---:|
| T1566 | Phishing | initial-access | 3051 | 2 | 80.3 |
| T1078 | Valid Accounts | stealth | 209 | 2 | 5.5 |
| T1189 | Drive-by Compromise | initial-access | 122 | 0 | 3.2 |
| T1190 | Exploit Public-Facing Application | initial-access | 120 | 0 | 3.2 |
| T1110 | Brute Force | credential-access | 106 | 3 | 2.8 |
| T1059 | Command and Scripting Interpreter | execution | 83 | 5 | 2.2 |
| T1204 | User Execution | execution | 66 | 2 | 1.7 |
| T1569 | System Services | execution | 59 | 1 | 1.6 |
| T1036 | Masquerading | stealth | 58 | 2 | 1.5 |
| T1021 | Remote Services | lateral-movement | 56 | 3 | 1.5 |

**What it means:** Phishing appears in 80.3% of confirmed incidents that carry a technique. No other technique passes 6%. About 65% of alerts have no technique, so this describes tagged incidents only.

<details><summary>Show the SQL</summary>

```sql
WITH RECURSIVE tree AS (
    SELECT technique_id AS root_id, technique_id FROM core.attack_techniques WHERE parent_technique_id IS NULL
    UNION ALL
    SELECT t.root_id, c.technique_id FROM tree t JOIN core.attack_techniques c ON c.parent_technique_id = t.technique_id
), tagged AS (
    SELECT DISTINCT tree.root_id, at.technique_id, a.incident_id
    FROM core.alert_techniques at JOIN tree USING (technique_id)
    JOIN core.incident_alerts a USING (incident_alert_id)
    JOIN rpt.v_incident v ON v.incident_id = a.incident_id AND v.is_confirmed
)
SELECT g.root_id AS technique, p.technique_name, p.primary_tactic,
       count(DISTINCT incident_id) AS confirmed_incidents,
       count(DISTINCT g.technique_id) FILTER (WHERE g.technique_id <> g.root_id) AS sub_techniques_seen,
       round(100.0 * count(DISTINCT incident_id) / (SELECT count(DISTINCT incident_id) FROM tagged), 1) AS pct_of_tagged
FROM tagged g JOIN core.attack_techniques p ON p.technique_id = g.root_id
GROUP BY 1, 2, 3 ORDER BY confirmed_incidents DESC LIMIT 10;
```

</details>

### Q12. Techniques that appear together

**Business question:** Which technique pairs point to one combined attack?

**SQL logic:** A self join on incident pairs up techniques, and a.id < b.id keeps each pair once. Lift compares the pair count with what chance would give, so common techniques do not win just by being common. Parent and child pairs are removed because they always occur together.

**Uses:** Self join, lift calculation, COUNT DISTINCT. **Data:** Real.

| technique_a | technique_b | incidents | lift |
|---|---|---:|---:|
| Masquerade Task or Service | Services Registry Permissions Weakness | 41 | 92.7 |
| Service Execution | Services Registry Permissions Weakness | 41 | 80.9 |
| Masquerade Task or Service | Service Execution | 41 | 80.9 |
| Masquerade Task or Service | Windows Service | 41 | 79.2 |
| Windows Service | Services Registry Permissions Weakness | 41 | 79.2 |
| Windows Service | Service Execution | 41 | 69.1 |
| Drive-by Compromise | Exploit Public-Facing Application | 111 | 28.8 |

**What it means:** Six of the seven pairs have exactly 41 incidents and combine Windows service techniques. That points to one repeated pattern, a malicious Windows service, and not to six separate findings.

<details><summary>Show the SQL</summary>

```sql
WITH it AS (
    SELECT DISTINCT a.incident_id, at.technique_id FROM core.alert_techniques at
    JOIN core.incident_alerts a USING (incident_alert_id) JOIN rpt.v_incident v ON v.incident_id = a.incident_id AND v.is_confirmed
), freq AS (SELECT technique_id, count(*) AS n FROM it GROUP BY 1), total AS (SELECT count(DISTINCT incident_id) AS n FROM it)
SELECT ta.technique_name AS technique_a, tb.technique_name AS technique_b, count(*) AS incidents,
       round(count(*)::numeric * t.n / (fa.n * fb.n), 1) AS lift
FROM it a JOIN it b ON a.incident_id = b.incident_id AND a.technique_id < b.technique_id
JOIN freq fa ON fa.technique_id = a.technique_id JOIN freq fb ON fb.technique_id = b.technique_id
JOIN core.attack_techniques ta ON ta.technique_id = a.technique_id JOIN core.attack_techniques tb ON tb.technique_id = b.technique_id
CROSS JOIN total t
WHERE split_part(a.technique_id, '.', 1) <> split_part(b.technique_id, '.', 1)
GROUP BY 1, 2, t.n, fa.n, fb.n HAVING count(*) >= 40 ORDER BY lift DESC, incidents DESC LIMIT 8;
```

</details>

### Q13. Indicators seen at several clients

**Business question:** Which indicators are shared across clients, and are they really bad?

**SQL logic:** Sharing alone proves nothing, because a common cloud address can appear everywhere. The confirmed rate of the linked incidents is shown beside it.

**Uses:** Multiple joins, HAVING on COUNT DISTINCT, conditional aggregation. **Data:** Real.

| indicator_type | intel_id | clients | incidents | confirmed_pct | false_positive_pct |
|---|---:|---:|---:|---:|---:|
| File Hash | 1 | 35 | 2172 | 27 | 32 |
| File Hash | 2 | 34 | 1551 | 13 | 6 |
| File Hash | 3 | 31 | 791 | 16 | 9 |
| File Hash | 7 | 26 | 452 | 15 | 29 |
| File Hash | 4 | 24 | 781 | 11 | 8 |
| File Hash | 10 | 20 | 309 | 8 | 5 |
| File Hash | 9 | 20 | 286 | 28 | 30 |
| File Hash | 27 | 18 | 80 | 26 | 18 |
| File Hash | 19 | 17 | 160 | 21 | 22 |
| File Hash | 20 | 17 | 71 | 20 | 30 |

**What it means:** The most widespread file hash appears at 35 clients, but only 27% of its incidents are confirmed. Several others are below 20%. These are probably common files that attackers and normal users both use. Being shared is not enough reason to block an indicator.

<details><summary>Show the SQL</summary>

```sql
WITH seen AS (
    SELECT DISTINCT e.intel_id, v.incident_id, v.organization_id, v.is_confirmed, v.is_false_positive
    FROM core.alert_evidence e JOIN core.incident_alerts a USING (incident_alert_id) JOIN rpt.v_incident v USING (incident_id)
    WHERE e.intel_id IS NOT NULL
)
SELECT ti.indicator_type, s.intel_id, count(DISTINCT organization_id) AS clients, count(*) AS incidents,
       round(100.0 * count(*) FILTER (WHERE is_confirmed) / count(*)) AS confirmed_pct,
       round(100.0 * count(*) FILTER (WHERE is_false_positive) / count(*)) AS false_positive_pct
FROM seen s JOIN core.threat_intelligence ti USING (intel_id)
GROUP BY 1, 2 HAVING count(DISTINCT organization_id) >= 5 ORDER BY clients DESC, incidents DESC LIMIT 10;
```

</details>

### Q14. Early warning from the first client hit

**Business question:** If one client confirms an incident, how often and how soon do its indicators reach another client?

**SQL logic:** The first sighting per client keeps the grade of that same incident, so nothing learned later leaks in. Clients are then put in time order, and LEAD gives the next client's time and grade. Only indicators whose first sighting was in a confirmed incident count.

**Uses:** ROW_NUMBER, LEAD, percentile_cont, chained CTEs. **Data:** Real.

| indicator_type | first_seen_in_confirmed | reached_second_client | spread_pct | also_confirmed_there | median_hours_warning |
|---|---:|---:|---:|---:|---:|
| URL | 3044 | 137 | 4.5 | 59 | 2.8 |
| IP | 1899 | 92 | 4.8 | 19 | 48.0 |
| File Hash | 1298 | 41 | 3.2 | 10 | 88.6 |

**What it means:** Sharing indicators gives limited warning. Only 3 to 5% reach a second client, and fewer still are confirmed there. When it does happen, a URL gives a median of 2.8 hours, against 2 days or more for IPs and files. URL sharing must be automatic to be useful.

<details><summary>Show the SQL</summary>

```sql
WITH sightings AS (
    SELECT e.intel_id, v.organization_id, a.alert_at, coalesce(v.is_confirmed, false) AS confirmed,
           ROW_NUMBER() OVER (PARTITION BY e.intel_id, v.organization_id ORDER BY a.alert_at, v.incident_id) AS rn
    FROM core.alert_evidence e JOIN core.incident_alerts a USING (incident_alert_id) JOIN rpt.v_incident v USING (incident_id)
    WHERE e.intel_id IS NOT NULL
), ordered AS (
    SELECT *, ROW_NUMBER() OVER w AS client_no, LEAD(alert_at) OVER w AS next_at, LEAD(confirmed) OVER w AS next_confirmed
    FROM sightings WHERE rn = 1 WINDOW w AS (PARTITION BY intel_id ORDER BY alert_at, organization_id)
)
SELECT ti.indicator_type, count(*) AS first_seen_in_confirmed, count(next_at) AS reached_second_client,
       round(100.0 * count(next_at) / count(*), 1) AS spread_pct,
       count(*) FILTER (WHERE next_confirmed) AS also_confirmed_there,
       round((percentile_cont(0.5) WITHIN GROUP (ORDER BY EXTRACT(epoch FROM next_at - alert_at) / 3600) FILTER (WHERE next_confirmed))::numeric, 1) AS median_hours_warning
FROM ordered JOIN core.threat_intelligence ti USING (intel_id)
WHERE client_no = 1 AND confirmed GROUP BY 1 ORDER BY reached_second_client DESC;
```

</details>

### Q15. Categories moving up or down

**Business question:** Which threats became more important in week 2?

**SQL logic:** Confirmed incidents are ranked within each week. The CTE is joined to itself on category to compare the weeks. FULL JOIN keeps categories that appear in only one.

**Uses:** RANK per partition, self join of a CTE, FULL JOIN. **Data:** Real.

| category_name | week_1 | week_2 | change | rank_1 | rank_2 | places_gained |
|---|---:|---:|---:|---:|---:|---:|
| SuspiciousActivity | 800 | 640 | -160 | 2 | 2 | 0 |
| InitialAccess | 1972 | 1814 | -158 | 1 | 1 | 0 |
| Impact | 177 | 21 | -156 | 4 | 12 | -8 |
| CommandAndControl | 399 | 359 | -40 | 3 | 3 | 0 |
| Malware | 131 | 159 | 28 | 5 | 4 | 1 |
| Execution | 87 | 106 | 19 | 8 | 5 | 3 |
| DefenseEvasion | 82 | 92 | 10 | 9 | 6 | 3 |
| CredentialAccess | 88 | 79 | -9 | 7 | 8 | -1 |
| Discovery | 42 | 33 | -9 | 11 | 10 | 1 |
| Exfiltration | 97 | 88 | -9 | 6 | 7 | -1 |

**What it means:** Impact incidents fell from 177 to 21. Almost all came from one client, so this is a single case ending and not a trend. Malware (+28) and execution (+19) rose slightly.

<details><summary>Show the SQL</summary>

```sql
WITH ranked AS (
    SELECT week_no, category_name, count(*) AS confirmed, RANK() OVER (PARTITION BY week_no ORDER BY count(*) DESC) AS rnk
    FROM rpt.v_incident WHERE is_confirmed GROUP BY 1, 2
)
SELECT category_name, coalesce(a.confirmed, 0) AS week_1, coalesce(b.confirmed, 0) AS week_2,
       coalesce(b.confirmed, 0) - coalesce(a.confirmed, 0) AS change,
       a.rnk AS rank_1, b.rnk AS rank_2, a.rnk - b.rnk AS places_gained
FROM (SELECT * FROM ranked WHERE week_no = 1) a FULL JOIN (SELECT * FROM ranked WHERE week_no = 2) b USING (category_name)
WHERE coalesce(a.confirmed, 0) + coalesce(b.confirmed, 0) >= 50
ORDER BY abs(coalesce(b.confirmed, 0) - coalesce(a.confirmed, 0)) DESC, category_name LIMIT 10;
```

</details>

### Q16. How attacks progress from one stage to the next

**Business question:** After a first alert, what usually comes next?

**SQL logic:** Alerts are put in time order within an incident and LAG gives the previous category. Rows where the category did not change are removed. Alerts with the same timestamp have no known order, so they are left out.

**Uses:** LAG over partitions, gaps removed with a filter, transition counting. **Data:** Real.

| transition | times | incidents | median_minutes |
|---|---:|---:|---:|
| SuspiciousActivity -> CommandAndControl | 383 | 84 | 22 |
| CommandAndControl -> SuspiciousActivity | 370 | 71 | 23 |
| DefenseEvasion -> Execution | 29 | 14 | 32 |
| DefenseEvasion -> Malware | 27 | 14 | 14 |
| Execution -> DefenseEvasion | 30 | 13 | 13 |
| LateralMovement -> Execution | 19 | 13 | 25 |
| DefenseEvasion -> LateralMovement | 27 | 12 | 24 |
| Execution -> Persistence | 15 | 12 | 49 |
| SuspiciousActivity -> InitialAccess | 12 | 12 | 88 |
| Execution -> LateralMovement | 19 | 11 | 28 |

**What it means:** Suspicious activity and command and control follow each other in both directions, about 22 minutes apart. The other paths have 11 to 14 incidents each and are hints only.

<details><summary>Show the SQL</summary>

```sql
WITH steps AS (
    SELECT a.incident_id, c.category_name, a.alert_at,
           LAG(c.category_name) OVER w AS prev_category, LAG(a.alert_at) OVER w AS prev_at
    FROM core.incident_alerts a JOIN core.threat_categories c USING (category_id)
    JOIN rpt.v_incident v ON v.incident_id = a.incident_id AND v.is_confirmed
    WINDOW w AS (PARTITION BY a.incident_id ORDER BY a.alert_at, a.incident_alert_id)
)
SELECT prev_category || ' -> ' || category_name AS transition, count(*) AS times, count(DISTINCT incident_id) AS incidents,
       round((percentile_cont(0.5) WITHIN GROUP (ORDER BY EXTRACT(epoch FROM alert_at - prev_at) / 60))::numeric) AS median_minutes
FROM steps WHERE prev_category <> category_name AND alert_at > prev_at
GROUP BY 1 HAVING count(DISTINCT incident_id) >= 10 ORDER BY incidents DESC, transition LIMIT 10;
```

</details>

### Q17. Can the tool's own verdict be trusted?

**Business question:** When a tool calls evidence malicious, do analysts agree?

**SQL logic:** Evidence is reduced to one worst verdict per incident before the join, so rows are not multiplied. A first version used three correlated EXISTS checks. It gave the same result but took about 2.7 times as long.

**Uses:** Pre-aggregation before joining, MIN over a CASE ranking, LEFT JOIN. **Data:** Real.

| worst_verdict | graded_incidents | confirmed_pct | false_positive_pct |
|---|---:|---:|---:|
| Malicious | 5520 | 37.8 | 8.8 |
| Suspicious | 10398 | 16.9 | 17.8 |
| No threats found | 1105 | 17.2 | 24.2 |
| No verdict | 23975 | 14.5 | 34.5 |

**What it means:** A malicious verdict makes confirmation more likely: 37.8% against 14.5% with no verdict. Even so, most incidents with a malicious verdict are not confirmed. It is a good way to order work, but not a reason to close or escalate automatically.

<details><summary>Show the SQL</summary>

```sql
WITH worst AS (
    SELECT a.incident_id, min(CASE e.last_verdict WHEN 'Malicious' THEN 1 WHEN 'Suspicious' THEN 2 WHEN 'NoThreatsFound' THEN 3 END) AS level
    FROM core.incident_alerts a JOIN core.alert_evidence e USING (incident_alert_id) GROUP BY 1
)
SELECT CASE coalesce(w.level, 4) WHEN 1 THEN 'Malicious' WHEN 2 THEN 'Suspicious' WHEN 3 THEN 'No threats found' ELSE 'No verdict' END AS worst_verdict,
       count(*) AS graded_incidents,
       round(100.0 * count(*) FILTER (WHERE is_confirmed) / count(*), 1) AS confirmed_pct,
       round(100.0 * count(*) FILTER (WHERE is_false_positive) / count(*), 1) AS false_positive_pct
FROM rpt.v_incident v LEFT JOIN worst w USING (incident_id) WHERE v.triage_grade IS NOT NULL
GROUP BY coalesce(w.level, 4) ORDER BY coalesce(w.level, 4);
```

</details>


## Incident response

File: `sql/analysis/03_incident_response.sql`

### Q18. Response times: average, median and 90th percentile

**Business question:** How fast is the SOC in the typical case and in the slow case?

**SQL logic:** Confirmed, analyst-handled incidents only. The average is shown beside the median and 90th percentile, because a few long cases pull it up.

**Uses:** percentile_cont, conditional aggregation. **Data:** Modelled.

| severity | resolved | mttd_hours | mtta_minutes | mttr_hours | median_resolve_hours | p90_resolve_hours |
|---|---:|---:|---:|---:|---:|---:|
| Critical | 178 | 8.4 | 13 | 18.1 | 8.6 | 36.9 |
| High | 456 | 6.5 | 37 | 27.4 | 19.6 | 49.4 |
| Medium | 1409 | 8.0 | 121 | 41.9 | 35.5 | 76.0 |
| Low | 1685 | 4.6 | 263 | 61.3 | 52.5 | 109.4 |

**What it means:** Simulated result. Critical cases average 18.1 hours but the median is 8.6, because a few run very long. Reporting only the average would make typical performance look twice as slow. Only resolved incidents are counted.

<details><summary>Show the SQL</summary>

```sql
SELECT severity, count(*) AS resolved,
       round(avg(detect_hours)::numeric, 1) AS mttd_hours, round(avg(ack_minutes)::numeric) AS mtta_minutes, round(avg(resolve_hours)::numeric, 1) AS mttr_hours,
       round((percentile_cont(0.5) WITHIN GROUP (ORDER BY resolve_hours))::numeric, 1) AS median_resolve_hours,
       round((percentile_cont(0.9) WITHIN GROUP (ORDER BY resolve_hours))::numeric, 1) AS p90_resolve_hours
FROM rpt.v_incident WHERE is_confirmed AND handling_mode = 'Analyst' AND resolved_at IS NOT NULL
GROUP BY severity, severity_rank ORDER BY severity_rank;
```

</details>

### Q19. Where the time goes

**Business question:** Which status holds incidents the longest?

**SQL logic:** Each status row holds only its start. LEAD supplies the next change as the end, and the snapshot closes the last row. Time after resolution is not response time, so Resolved and Closed are left out.

**Uses:** LEAD, share of total, status-duration analysis. **Data:** Modelled.

| status | incidents | total_hours | pct_of_time | median_hours_per_visit |
|---|---:|---:|---:|---:|
| Investigating | 23413 | 662095 | 83.2 | 16.9 |
| New | 23450 | 59837 | 7.5 | 1.1 |
| Contained | 2093 | 39438 | 5.0 | 14.9 |
| Pending | 3971 | 30366 | 3.8 | 6.0 |
| Acknowledged | 23418 | 3244 | 0.4 | 0.1 |
| Reopened | 499 | 444 | 0.1 | 0.9 |

**What it means:** Simulated result. Investigation takes 83.2% of open time and waiting for pick-up only 7.5%. Faster triage alone would change MTTR very little.

<details><summary>Show the SQL</summary>

```sql
WITH spans AS (
    SELECT h.incident_id, h.to_status, h.changed_at,
           coalesce(LEAD(h.changed_at) OVER (PARTITION BY h.incident_id ORDER BY h.sequence_no), v.snapshot_at) AS ended_at
    FROM core.incident_status_history h JOIN rpt.v_incident v USING (incident_id) WHERE v.handling_mode = 'Analyst'
), s AS (
    SELECT incident_id, to_status, EXTRACT(epoch FROM ended_at - changed_at) / 3600 AS hours FROM spans WHERE to_status NOT IN ('Resolved', 'Closed')
)
SELECT to_status AS status, count(DISTINCT incident_id) AS incidents, round(sum(hours)) AS total_hours,
       round(100.0 * sum(hours) / sum(sum(hours)) OVER (), 1) AS pct_of_time,
       round((percentile_cont(0.5) WITHIN GROUP (ORDER BY hours))::numeric, 1) AS median_hours_per_visit
FROM s GROUP BY 1 ORDER BY total_hours DESC;
```

</details>

### Q20. Backlog at the end of each day

**Business question:** Is the open workload growing or shrinking?

**SQL logic:** Each status change that opens or closes work becomes +1 or -1, and a running total gives the open count. Reopened incidents add +1 again. Incidents from before 3 June were excluded, so the count starts from zero and the first two days show the system filling up. This avoids comparing every incident with every day.

**Uses:** Event ledger (+1/-1), running total, two-step aggregation. **Data:** Modelled.

| day | weekday | opened | resolved | net | open_at_day_end |
|---|---|---:|---:|---:|---:|
| 2024-06-03 | Mon | 4141 | 1931 | 2210 | 2210 |
| 2024-06-04 | Tue | 4385 | 3339 | 1046 | 3256 |
| 2024-06-05 | Wed | 3438 | 3396 | 42 | 3298 |
| 2024-06-06 | Thu | 3534 | 3583 | -49 | 3249 |
| 2024-06-07 | Fri | 2988 | 3440 | -452 | 2797 |
| 2024-06-08 | Sat | 1347 | 2337 | -990 | 1807 |
| 2024-06-09 | Sun | 1532 | 1768 | -236 | 1571 |
| 2024-06-10 | Mon | 3623 | 2605 | 1018 | 2589 |
| 2024-06-11 | Tue | 3803 | 3381 | 422 | 3011 |
| 2024-06-12 | Wed | 3913 | 3750 | 163 | 3174 |
| 2024-06-13 | Thu | 4258 | 4178 | 80 | 3254 |
| 2024-06-14 | Fri | 2648 | 3391 | -743 | 2511 |
| 2024-06-15 | Sat | 1023 | 2082 | -1059 | 1452 |
| 2024-06-16 | Sun | 951 | 1328 | -377 | 1075 |

**What it means:** The backlog grows from Monday and is worked down at the weekend. It peaked at 3,298 on 5 June and closed at 1,075. The first two days reflect an empty starting point.

<details><summary>Show the SQL</summary>

```sql
WITH ledger AS (
    SELECT (changed_at AT TIME ZONE 'UTC')::date AS day,
           CASE WHEN to_status IN ('New', 'Reopened') THEN 1 WHEN to_status = 'Resolved' THEN -1 ELSE 0 END AS delta
    FROM core.incident_status_history
), daily AS (
    SELECT day, sum((delta = 1)::int) AS opened, sum((delta = -1)::int) AS resolved, sum(delta) AS net FROM ledger GROUP BY day
)
SELECT day, to_char(day, 'Dy') AS weekday, opened, resolved, net, SUM(net) OVER (ORDER BY day) AS open_at_day_end
FROM daily ORDER BY day;
```

</details>

### Q21. Resolution by detection-day cohort

**Business question:** Are newer incidents being resolved as quickly as older ones?

**SQL logic:** Each detection day is a cohort. A cell is NULL when the cohort has not been watched long enough, because showing a low number there would look like poor performance.

**Uses:** Cohort analysis, censoring rule, CASE with NULL. **Data:** Modelled.

| cohort | analyst_incidents | within_24h_pct | within_48h_pct | within_72h_pct |
|---|---:|---:|---:|---:|
| 2024-06-03 | 2514 | 44.2 | 78.2 | 90.6 |
| 2024-06-04 | 2586 | 39.6 | 75.2 | 89.7 |
| 2024-06-05 | 2015 | 37.3 | 74.7 | 88.1 |
| 2024-06-06 | 2082 | 45.1 | 79.5 | 91.1 |
| 2024-06-07 | 1669 | 46.5 | 78.3 | 90.6 |
| 2024-06-08 | 679 | 30.8 | 66.3 | 84.5 |
| 2024-06-09 | 806 | 32.9 | 70.3 | 86.4 |
| 2024-06-10 | 2098 | 45.4 | 80.2 | 92.4 |
| 2024-06-11 | 2193 | 44.4 | 78.3 | 91.0 |
| 2024-06-12 | 2194 | 45.9 | 79.9 | 92.2 |
| 2024-06-13 | 2249 | 45.5 | 80.7 | 92.6 |
| 2024-06-14 | 1423 | 44.3 | 78.1 |  |
| 2024-06-15 | 480 | 32.7 |  |  |
| 2024-06-16 | 462 |  |  |  |

**What it means:** Simulated result. Weekend cohorts are slower: about 31 to 33% are resolved within 24 hours, against 37 to 47% on weekdays. Later weekdays are stable, so there is no sign of decline.

<details><summary>Show the SQL</summary>

```sql
SELECT detected_on AS cohort, count(*) AS analyst_incidents,
       CASE WHEN max(snapshot_at) >= (detected_on + 1)::timestamp AT TIME ZONE 'UTC' + interval '24 hours' THEN round(100.0 * count(*) FILTER (WHERE resolve_hours <= 24) / count(*), 1) END AS within_24h_pct,
       CASE WHEN max(snapshot_at) >= (detected_on + 1)::timestamp AT TIME ZONE 'UTC' + interval '48 hours' THEN round(100.0 * count(*) FILTER (WHERE resolve_hours <= 48) / count(*), 1) END AS within_48h_pct,
       CASE WHEN max(snapshot_at) >= (detected_on + 1)::timestamp AT TIME ZONE 'UTC' + interval '72 hours' THEN round(100.0 * count(*) FILTER (WHERE resolve_hours <= 72) / count(*), 1) END AS within_72h_pct
FROM rpt.v_incident WHERE handling_mode = 'Analyst' GROUP BY detected_on ORDER BY detected_on;
```

</details>

### Q22. Why SLA breaches happen

**Business question:** Are breaches caused by slow pick-up, waiting, or attacks that keep going?

**SQL logic:** Each breach gets one cause, tested in order: the last real alert came after the deadline; pick-up missed its own target; removing pending time would have met the deadline; otherwise the investigation itself was too long.

**Uses:** LEAD, priority CASE, LEFT JOIN to an aggregate, share of total. **Data:** Modelled, with real alert times.

| cause | breaches | pct | critical | gold_tier |
|---|---:|---:|---:|---:|
| 1 Attack still raising alerts at the deadline | 236 | 18.6 | 163 | 123 |
| 2 Picked up late | 148 | 11.7 | 3 | 78 |
| 3 Waiting on the client | 115 | 9.1 | 19 | 57 |
| 4 Long investigation | 767 | 60.6 | 20 | 405 |

**What it means:** 60.6% of breaches come from long investigations. For critical incidents the reason differs: 163 of 205 breached because real alerts were still arriving at the deadline. Critical SLAs may need a containment target instead of a resolution target. Severity rises with alert count in this model, which strengthens the pattern.

<details><summary>Show the SQL</summary>

```sql
WITH pending AS (
    SELECT incident_id, sum(ended - changed_at) AS pending_time FROM (
        SELECT h.incident_id, h.to_status, h.changed_at, coalesce(LEAD(h.changed_at) OVER (PARTITION BY h.incident_id ORDER BY h.sequence_no), p.snapshot_at) AS ended
        FROM core.incident_status_history h CROSS JOIN stg.period p) x
    WHERE to_status = 'Pending' GROUP BY 1
), breach AS (
    SELECT v.*, CASE
        WHEN last_alert_at > resolve_due_at THEN '1 Attack still raising alerts at the deadline'
        WHEN coalesce(ack_minutes, 1e9) > ack_target_minutes THEN '2 Picked up late'
        WHEN coalesce(resolved_at, snapshot_at) - coalesce(pending_time, interval '0') <= resolve_due_at THEN '3 Waiting on the client'
        ELSE '4 Long investigation' END AS cause
    FROM rpt.v_incident v LEFT JOIN pending USING (incident_id) WHERE NOT v.sla_met AND v.handling_mode = 'Analyst'
)
SELECT cause, count(*) AS breaches, round(100.0 * count(*) / sum(count(*)) OVER (), 1) AS pct,
       count(*) FILTER (WHERE severity = 'Critical') AS critical, count(*) FILTER (WHERE service_tier = 'Gold') AS gold_tier
FROM breach GROUP BY 1 ORDER BY 1;
```

</details>

### Q23. Pick-up speed by day and shift

**Business question:** When does the queue overwhelm the staff on duty?

**SQL logic:** Median minutes to acknowledge, pivoted so each day is a row and each shift a column. The shift is the one the incident arrived in.

**Uses:** Pivot with FILTER, percentile_cont, date bucketing. **Data:** Modelled queue, real arrivals.

| detected_on | weekday | analyst_incidents | night_median_min | day_median_min | evening_median_min | picked_up_in_target_pct |
|---|---|---:|---:|---:|---:|---:|
| 2024-06-03 | Mon | 2514 | 34 | 48 | 142 | 89.2 |
| 2024-06-04 | Tue | 2586 | 242 | 203 | 303 | 46.4 |
| 2024-06-05 | Wed | 2015 | 451 | 281 | 267 | 50.3 |
| 2024-06-06 | Thu | 2082 | 238 | 47 | 84 | 93.7 |
| 2024-06-07 | Fri | 1669 | 44 | 34 | 38 | 98.7 |
| 2024-06-08 | Sat | 679 | 44 | 37 | 36 | 98.1 |
| 2024-06-09 | Sun | 806 | 40 | 36 | 36 | 99.0 |
| 2024-06-10 | Mon | 2098 | 36 | 44 | 65 | 98.3 |
| 2024-06-11 | Tue | 2193 | 43 | 41 | 78 | 98.9 |
| 2024-06-12 | Wed | 2194 | 59 | 43 | 79 | 98.2 |
| 2024-06-13 | Thu | 2249 | 67 | 48 | 64 | 98.3 |
| 2024-06-14 | Fri | 1423 | 45 | 36 | 38 | 98.5 |
| 2024-06-15 | Sat | 480 | 45 | 41 | 42 | 98.1 |
| 2024-06-16 | Sun | 462 | 38 | 48 | 38 | 98.4 |

**What it means:** On 4 June, 2,586 incidents reached analysts and only 46.4% were picked up in time. On 13 June, 2,249 arrived and 98.3% were. In this model, capacity breaks at roughly 2,300 to 2,500 analyst incidents a day.

<details><summary>Show the SQL</summary>

```sql
SELECT detected_on, to_char(detected_on, 'Dy') AS weekday, count(*) AS analyst_incidents,
       round((percentile_cont(0.5) WITHIN GROUP (ORDER BY ack_minutes) FILTER (WHERE h < 8))::numeric) AS night_median_min,
       round((percentile_cont(0.5) WITHIN GROUP (ORDER BY ack_minutes) FILTER (WHERE h BETWEEN 8 AND 15))::numeric) AS day_median_min,
       round((percentile_cont(0.5) WITHIN GROUP (ORDER BY ack_minutes) FILTER (WHERE h >= 16))::numeric) AS evening_median_min,
       round(100.0 * count(*) FILTER (WHERE ack_minutes <= ack_target_minutes) / count(ack_minutes), 1) AS picked_up_in_target_pct
FROM (SELECT *, EXTRACT(hour FROM detected_at)::int AS h FROM rpt.v_incident WHERE handling_mode = 'Analyst') x
GROUP BY 1 ORDER BY 1;
```

</details>

### Q24. Fair comparison of analysts

**Business question:** Who is faster or slower than colleagues with the same kind of work?

**SQL logic:** Raw averages punish people who take hard cases. Each incident is compared with the median for the same severity and grade, and the ratios are averaged on a log scale. 1.00 means as expected, 1.20 means 20% slower.

**Uses:** Peer benchmark join, RANK within partition, HAVING, ratio of actual to expected. **Data:** Modelled.

| role_tier | employee_code | shift | resolved | time_index | rank_in_tier |
|---|---|---|---:|---:|---:|
| L1 | SOC-138 | Evening | 418 | 0.70 | 1 |
| L1 | SOC-074 | Day | 372 | 0.73 | 2 |
| L1 | SOC-072 | Day | 326 | 0.75 | 3 |
| L1 | SOC-124 | Evening | 157 | 1.32 | 79 |
| L1 | SOC-077 | Day | 146 | 1.41 | 80 |
| L1 | SOC-129 | Evening | 116 | 1.45 | 81 |
| L2 | SOC-054 | Day | 72 | 0.75 | 1 |
| L2 | SOC-056 | Day | 74 | 0.86 | 2 |
| L2 | SOC-057 | Day | 71 | 0.89 | 3 |
| L2 | SOC-052 | Day | 75 | 1.15 | 14 |
| L2 | SOC-062 | Day | 71 | 1.20 | 15 |
| L2 | SOC-061 | Day | 75 | 1.48 | 16 |

**What it means:** Simulated result. After adjusting for severity and grade, the slowest L1 analyst takes about twice as long as the fastest (1.45 against 0.70). A real SOC should use this to start a conversation, not to score people.

<details><summary>Show the SQL</summary>

```sql
WITH peer AS (
    SELECT severity, triage_grade, percentile_cont(0.5) WITHIN GROUP (ORDER BY resolve_hours) AS expected
    FROM rpt.v_incident WHERE handling_mode = 'Analyst' AND resolved_at IS NOT NULL GROUP BY 1, 2
), scored AS (
    SELECT a.employee_code, a.role_tier, a.shift, count(*) AS resolved, exp(avg(ln(v.resolve_hours / p.expected))) AS time_index
    FROM rpt.v_incident v JOIN peer p USING (severity, triage_grade) JOIN core.security_analysts a ON a.analyst_id = v.assigned_analyst_id
    WHERE v.resolved_at IS NOT NULL GROUP BY 1, 2, 3 HAVING count(*) >= 60
), ranked AS (
    SELECT *, RANK() OVER (PARTITION BY role_tier ORDER BY time_index) AS fastest, RANK() OVER (PARTITION BY role_tier ORDER BY time_index DESC) AS slowest FROM scored
)
SELECT role_tier, employee_code, shift, resolved, round(time_index::numeric, 2) AS time_index, fastest AS rank_in_tier
FROM ranked WHERE fastest <= 3 OR slowest <= 3 ORDER BY role_tier, time_index;
```

</details>

### Q25. Workload rolled up the reporting line

**Business question:** Is work shared evenly between teams?

**SQL logic:** The recursive CTE starts at each lead and walks down, so a lead's total includes everyone below them, however many levels there are. The open count per person shows real pressure better than the team total.

**Uses:** Recursive CTE (hierarchy), path column, LEFT JOIN. **Data:** Modelled.

| team_lead | shift | team_size | incidents | per_person | open_now | sla_pct |
|---|---|---:|---:|---:|---:|---:|
| Joshua Fernandez | Night | 18 | 3148 | 175 | 132 | 94.7 |
| Angela Miller | Day | 16 | 2800 | 175 | 63 | 95.1 |
| Peter Pacheco | Evening | 19 | 3231 | 170 | 144 | 93.2 |
| Christine Ramos | Evening | 19 | 3214 | 169 | 150 | 94.7 |
| Karen Romero | Night | 17 | 2868 | 169 | 152 | 93.5 |
| Cesar Butler | Day | 17 | 2819 | 166 | 96 | 94.9 |
| Sara Roach | Evening | 17 | 2697 | 159 | 196 | 94.4 |
| Stephanie Richardson | Day | 18 | 2641 | 147 | 107 | 94.5 |

**What it means:** Simulated result. Incidents per person range from 147 to 175. Sara Roach's team has the most open incidents (196) with a below-average load, so its open work deserves a look.

<details><summary>Show the SQL</summary>

```sql
WITH RECURSIVE tree AS (
    SELECT analyst_id, manager_id, analyst_id AS lead_id, 0 AS depth FROM core.security_analysts WHERE role_tier = 'Lead'
    UNION ALL
    SELECT a.analyst_id, a.manager_id, t.lead_id, t.depth + 1 FROM core.security_analysts a JOIN tree t ON a.manager_id = t.analyst_id
)
SELECT l.full_name AS team_lead, l.shift, count(DISTINCT t.analyst_id) - 1 AS team_size,
       count(v.incident_id) AS incidents, round(1.0 * count(v.incident_id) / (count(DISTINCT t.analyst_id) - 1)) AS per_person,
       count(*) FILTER (WHERE v.is_open) AS open_now,
       round(100.0 * count(*) FILTER (WHERE v.sla_met) / count(v.sla_met), 1) AS sla_pct
FROM tree t JOIN core.security_analysts l ON l.analyst_id = t.lead_id
LEFT JOIN rpt.v_incident v ON v.assigned_analyst_id = t.analyst_id
GROUP BY l.analyst_id, l.full_name, l.shift ORDER BY per_person DESC;
```

</details>

### Q26. Work list for the next shift

**Business question:** Which open incidents should be worked first?

**SQL logic:** Open incidents that can still meet their deadline come first, ordered by time left, because effort there still changes the result. Critical and High only.

**Uses:** ROW_NUMBER with a business ORDER BY, interval arithmetic. **Data:** Modelled.

| work_order | incident_id | severity | service_tier | category_name | current_status | hours_left |
|---:|---:|---|---|---|---|---:|
| 1 | 40227 | High | Gold | SuspiciousActivity | Investigating | 1.9 |
| 2 | 40099 | High | Silver | LateralMovement | Investigating | 10.3 |
| 3 | 40287 | High | Silver | LateralMovement | Investigating | 16.0 |
| 4 | 40391 | High | Silver | LateralMovement | Investigating | 18.6 |
| 5 | 40392 | High | Silver | LateralMovement | Investigating | 18.6 |
| 6 | 40415 | High | Silver | LateralMovement | Investigating | 19.3 |
| 7 | 40824 | High | Gold | Execution | Investigating | 19.6 |
| 8 | 40905 | High | Gold | Execution | Investigating | 21.2 |
| 9 | 40052 | High | Bronze | Execution | Investigating | 21.4 |
| 10 | 40478 | High | Silver | LateralMovement | Investigating | 22.3 |

**What it means:** The first case has 1.9 hours left. Six of the next nine are lateral movement at the same client (Client 0014) and should be checked together, as they may be related. No critical incident could still meet its deadline.

<details><summary>Show the SQL</summary>

```sql
SELECT ROW_NUMBER() OVER (ORDER BY severity_rank, resolve_due_at) AS work_order, incident_id, severity, service_tier, category_name, current_status,
       round((EXTRACT(epoch FROM resolve_due_at - snapshot_at) / 3600)::numeric, 1) AS hours_left
FROM rpt.v_incident WHERE is_open AND resolve_due_at > snapshot_at AND severity_rank <= 2
ORDER BY work_order LIMIT 10;
```

</details>

### Q27. Cost of reopened incidents

**Business question:** How much does rework cost?

**SQL logic:** EXISTS marks incidents that were ever reopened. Comparing medians within severity avoids mixing case types.

**Uses:** Semi-join (correlated EXISTS), filtered percentiles. **Data:** Modelled.

| severity | reopened | reopened_pct | median_hours_once | median_hours_reopened |
|---|---:|---:|---:|---:|
| Critical | 9 | 2.1 | 12.0 | 40.4 |
| High | 59 | 2.2 | 13.9 | 48.4 |
| Medium | 232 | 2.2 | 23.3 | 60.7 |
| Low | 179 | 2.1 | 37.1 | 84.3 |

**What it means:** Simulated result. About 2% of incidents are reopened, and they take two to three and a half times as long. Reopening is rare, so it matters less than long investigations.

<details><summary>Show the SQL</summary>

```sql
SELECT severity,
       count(*) FILTER (WHERE reopened) AS reopened, round(100.0 * count(*) FILTER (WHERE reopened) / count(*), 1) AS reopened_pct,
       round((percentile_cont(0.5) WITHIN GROUP (ORDER BY resolve_hours) FILTER (WHERE NOT reopened))::numeric, 1) AS median_hours_once,
       round((percentile_cont(0.5) WITHIN GROUP (ORDER BY resolve_hours) FILTER (WHERE reopened))::numeric, 1) AS median_hours_reopened
FROM (SELECT v.*, EXISTS (SELECT 1 FROM core.incident_status_history h WHERE h.incident_id = v.incident_id AND h.to_status = 'Reopened') AS reopened
      FROM rpt.v_incident v WHERE handling_mode = 'Analyst' AND resolved_at IS NOT NULL) x
GROUP BY severity, severity_rank ORDER BY severity_rank;
```

</details>


## Assets and vulnerabilities

File: `sql/analysis/04_assets_and_vulnerabilities.sql`

### Q28. Recurrence rate by category

**Business question:** Which threats come back on the same device?

**SQL logic:** A week 2 confirmed incident counts as a repeat if the same asset had a confirmed incident of the same category 1 to 7 days earlier. Week 1 is not measured, as it has no full week before it. Pairs that share an alert are one event recorded twice and are ignored.

**Uses:** Self join as a semi-join (EXISTS), ROLLUP, date-range predicate. **Data:** Real.

| category | tested | repeats | recurrence_pct |
|---|---:|---:|---:|
| All categories | 1057 | 238 | 22.5 |
| Impact | 20 | 18 | 90.0 |
| Discovery | 32 | 14 | 43.8 |
| SuspiciousActivity | 205 | 54 | 26.3 |
| CommandAndControl | 355 | 92 | 25.9 |
| Persistence | 24 | 6 | 25.0 |
| Execution | 24 | 6 | 25.0 |
| Ransomware | 61 | 7 | 11.5 |
| CredentialAccess | 40 | 4 | 10.0 |
| Malware | 159 | 15 | 9.4 |
| DefenseEvasion | 86 | 8 | 9.3 |

**What it means:** 22.5% of confirmed week 2 incidents repeat an earlier one on the same device. Impact is highest at 90%, but all 20 incidents belong to one client, so it is not a general rate. Command and control (25.9% of 355) is the firmer finding: the first clean-up is often incomplete.

<details><summary>Show the SQL</summary>

```sql
WITH c AS (SELECT * FROM rpt.v_incident WHERE is_confirmed AND asset_id IS NOT NULL), tested AS (
    SELECT w.*, EXISTS (
        SELECT 1 FROM c p WHERE p.asset_id = w.asset_id AND p.category_id = w.category_id
          AND p.detected_at BETWEEN w.detected_at - interval '7 days' AND w.detected_at - interval '1 day'
          AND NOT EXISTS (SELECT 1 FROM core.incident_alerts a JOIN core.incident_alerts b USING (source_alert_id)
                          WHERE a.incident_id = w.incident_id AND b.incident_id = p.incident_id)) AS is_repeat
    FROM c w WHERE w.week_no = 2)
SELECT coalesce(category_name, 'All categories') AS category, count(*) AS tested, count(*) FILTER (WHERE is_repeat) AS repeats,
       round(100.0 * count(*) FILTER (WHERE is_repeat) / count(*), 1) AS recurrence_pct
FROM tested GROUP BY ROLLUP (category_name) HAVING count(*) >= 20 ORDER BY GROUPING(category_name) DESC, recurrence_pct DESC;
```

</details>

### Q29. Waves of incidents on one device

**Business question:** Which devices are hit in long, continuous waves?

**SQL logic:** An incident starts a new wave if more than 24 hours passed since the last one on that device. A running sum of those starts gives every wave its own number, which can then be grouped.

**Uses:** Gaps and islands (LAG + running SUM), chained CTEs. **Data:** Real.

| asset_id | organization_name | wave_no | incidents | days_long | confirmed_pct |
|---:|---|---:|---:|---:|---:|
| 5787 | Client 0022 | 1 | 478 | 4.4 | 0 |
| 3940 | Client 0012 | 1 | 300 | 4.6 | 0 |
| 4346 | Client 0014 | 1 | 287 | 12.4 | 0 |
| 3940 | Client 0012 | 2 | 237 | 4.0 | 0 |
| 3941 | Client 0012 | 1 | 180 | 5.1 | 0 |
| 5349 | Client 0019 | 1 | 164 | 4.8 | 0 |
| 3941 | Client 0012 | 2 | 156 | 3.6 | 0 |
| 3875 | Client 0010 | 1 | 141 | 10.5 | 0 |

**What it means:** The eight largest waves contain 1,943 incidents and not one was confirmed. One device raised 478 in 4.4 days. These are faulty rules or expected behaviour, and each needs one fix instead of hundreds of tickets.

<details><summary>Show the SQL</summary>

```sql
WITH flagged AS (
    SELECT asset_id, organization_name, incident_id, detected_at, is_confirmed,
           CASE WHEN detected_at - LAG(detected_at) OVER w <= interval '24 hours' THEN 0 ELSE 1 END AS starts_wave
    FROM rpt.v_incident WHERE asset_id IS NOT NULL WINDOW w AS (PARTITION BY asset_id ORDER BY detected_at, incident_id)
), waves AS (
    SELECT *, SUM(starts_wave) OVER (PARTITION BY asset_id ORDER BY detected_at, incident_id) AS wave_no FROM flagged
)
SELECT asset_id, organization_name, wave_no, count(*) AS incidents,
       round((EXTRACT(epoch FROM max(detected_at) - min(detected_at)) / 86400)::numeric, 1) AS days_long,
       round(100.0 * count(*) FILTER (WHERE is_confirmed) / count(*)) AS confirmed_pct
FROM waves GROUP BY 1, 2, 3 ORDER BY incidents DESC LIMIT 8;
```

</details>

### Q30. How concentrated are incidents on a few devices?

**Business question:** Would fixing a small group of devices remove much of the load?

**SQL logic:** Devices with at least one incident are split into ten equal groups by incident count. The share of the top group shows the concentration.

**Uses:** NTILE, window share, two-level aggregation. **Data:** Real.

| device_group | devices | incidents | pct_of_incidents | per_device | confirmed_pct |
|---|---:|---:|---:|---:|---:|
| Top 10% of devices | 741 | 9237 | 49.6 | 12.5 | 7.4 |
| Next 40% | 2961 | 5674 | 30.5 | 1.9 | 12.9 |
| Bottom 50% | 3700 | 3700 | 19.9 | 1.0 | 25.5 |

**What it means:** The top 10% of devices create 49.6% of device incidents, but only 7.4% of those are confirmed. Devices with one incident are confirmed 25.5% of the time. The devices that shout loudest matter least.

<details><summary>Show the SQL</summary>

```sql
WITH d AS (SELECT asset_id, count(*) AS n, count(*) FILTER (WHERE is_confirmed) AS confirmed FROM rpt.v_incident WHERE asset_id IS NOT NULL GROUP BY 1),
     t AS (SELECT *, NTILE(10) OVER (ORDER BY n DESC, asset_id) AS decile FROM d)
SELECT CASE WHEN decile = 1 THEN 'Top 10% of devices' WHEN decile <= 5 THEN 'Next 40%' ELSE 'Bottom 50%' END AS device_group,
       count(*) AS devices, sum(n) AS incidents, round(100.0 * sum(n) / sum(sum(n)) OVER (), 1) AS pct_of_incidents,
       round(avg(n), 1) AS per_device, round(100.0 * sum(confirmed) / sum(n), 1) AS confirmed_pct
FROM t GROUP BY 1 ORDER BY min(decile);
```

</details>

### Q31. Open exploited vulnerabilities by platform

**Business question:** Where are known exploited weaknesses still open?

**SQL logic:** Overdue means open for more than 30 days since it was found. CISA's own due date is not used, because many findings are newer than that date.

**Uses:** Multiple LEFT JOINs, conditional aggregation, COUNT DISTINCT. **Data:** Real CVEs, modelled links.

| platform | assets | open_findings | assets_exposed | exposed_pct | open_over_30_days | open_ransomware_linked |
|---|---:|---:|---:|---:|---:|---:|
| Windows | 7649 | 2347 | 2019 | 26.4 | 734 | 919 |
| Linux | 1204 | 420 | 358 | 29.7 | 62 | 179 |
| macOS | 941 | 297 | 250 | 26.6 | 134 | 0 |
| VMware | 156 | 25 | 23 | 14.7 | 4 | 8 |
| Cisco | 93 | 17 | 15 | 16.1 | 4 | 3 |
| Fortinet | 74 | 14 | 14 | 18.9 | 1 | 13 |

**What it means:** The vulnerabilities are real and their links to devices are simulated. Windows has the most open findings (2,347). Linux has the highest share of exposed devices (29.7%).

<details><summary>Show the SQL</summary>

```sql
SELECT a.platform, count(DISTINCT a.asset_id) AS assets,
       count(*) FILTER (WHERE av.remediated_on IS NULL AND av.cve_id IS NOT NULL) AS open_findings,
       count(DISTINCT a.asset_id) FILTER (WHERE av.remediated_on IS NULL AND av.cve_id IS NOT NULL) AS assets_exposed,
       round(100.0 * count(DISTINCT a.asset_id) FILTER (WHERE av.remediated_on IS NULL AND av.cve_id IS NOT NULL) / count(DISTINCT a.asset_id), 1) AS exposed_pct,
       count(*) FILTER (WHERE av.remediated_on IS NULL AND av.found_on < p.snapshot_at::date - 30) AS open_over_30_days,
       count(*) FILTER (WHERE av.remediated_on IS NULL AND v.used_in_ransomware) AS open_ransomware_linked
FROM core.assets a CROSS JOIN stg.period p
LEFT JOIN core.asset_vulnerabilities av USING (asset_id) LEFT JOIN core.vulnerabilities v USING (cve_id)
GROUP BY 1 ORDER BY open_findings DESC;
```

</details>

### Q32. Patch priority list

**Business question:** Which devices should be patched first?

**SQL logic:** Vulnerabilities and incidents are summed in separate CTEs before joining. Joining both directly would multiply their rows. The score is a stated rule of thumb: criticality, exposure, ransomware-linked findings and confirmed incidents.

**Uses:** Weighted score, DENSE_RANK, CTE per fact to avoid fan-out. **Data:** Real incidents and CVEs, modelled asset details.

| priority | asset_id | asset_type | platform | criticality | is_internet_facing | open_cves | ransomware_cves | oldest_days | confirmed_incidents | score |
|---:|---:|---|---|---:|---|---:|---:|---:|---:|---:|
| 1 | 4347 | Network Device | Cisco | 2 | t | 2 | 0 | 10 | 8 | 85 |
| 1 | 9816 | Server | VMware | 1 | t | 2 | 1 | 5 | 1 | 85 |
| 2 | 10114 | Server | Windows | 1 | t | 1 | 1 | 24 | 1 | 80 |
| 2 | 52 | Cloud Workload | Linux | 1 | t | 2 | 1 | 4 | 0 | 80 |
| 2 | 6389 | Cloud Workload | Linux | 1 | t | 1 | 1 | 2 | 1 | 80 |
| 3 | 769 | Network Device | Cisco | 1 | t | 1 | 1 | 13 | 0 | 75 |
| 3 | 8483 | Server | Linux | 1 | f | 1 | 1 | 12 | 4 | 75 |
| 3 | 584 | Cloud Workload | Linux | 1 | t | 1 | 1 | 9 | 0 | 75 |
| 3 | 4216 | Server | Linux | 1 | t | 1 | 1 | 4 | 0 | 75 |
| 3 | 7468 | Network Device | Fortinet | 1 | t | 1 | 1 | 4 | 0 | 75 |

**What it means:** The two top devices tie for different reasons: one for eight confirmed incidents, the other for its criticality and a ransomware-linked weakness. The score is a transparent rule of thumb, and a real team should agree the weights.

<details><summary>Show the SQL</summary>

```sql
WITH vuln AS (
    SELECT asset_id, count(*) AS open_cves, count(*) FILTER (WHERE used_in_ransomware) AS ransomware_cves, max(p.snapshot_at::date - found_on) AS oldest_days
    FROM core.asset_vulnerabilities JOIN core.vulnerabilities USING (cve_id) CROSS JOIN stg.period p WHERE remediated_on IS NULL GROUP BY 1
), inc AS (SELECT asset_id, count(*) AS confirmed FROM rpt.v_incident WHERE is_confirmed AND asset_id IS NOT NULL GROUP BY 1), scored AS (
    SELECT a.asset_id, a.asset_type, a.platform, a.criticality, a.is_internet_facing, v.open_cves, v.ransomware_cves, v.oldest_days, coalesce(i.confirmed, 0) AS confirmed_incidents,
           (5 - a.criticality) * 10 + a.is_internet_facing::int * 20 + v.open_cves * 5 + v.ransomware_cves * 10 + LEAST(coalesce(i.confirmed, 0), 5) * 5 AS score
    FROM core.assets a JOIN vuln v USING (asset_id) LEFT JOIN inc i USING (asset_id))
SELECT DENSE_RANK() OVER (ORDER BY score DESC) AS priority, * FROM scored ORDER BY score DESC, oldest_days DESC, asset_id LIMIT 10;
```

</details>

### Q33. Patching speed by month found

**Business question:** Is patching getting faster?

**SQL logic:** Findings are grouped by the month they were found. Months that have not had the full 30 or 60 days are shown as NULL.

**Uses:** Monthly cohort analysis, censoring, date_trunc. **Data:** Modelled.

| found_month | findings | fixed_14d_pct | fixed_30d_pct | fixed_60d_pct |
|---|---:|---:|---:|---:|
| 2023-12 | 1206 | 28.6 | 59.4 | 82.1 |
| 2024-01 | 1253 | 28.4 | 57.5 | 82.8 |
| 2024-02 | 1349 | 28.5 | 59.2 | 82.4 |
| 2024-03 | 1657 | 29.3 | 59.7 | 82.4 |
| 2024-04 | 1546 | 28.6 | 57.9 |  |
| 2024-05 | 2100 | 28.0 |  |  |

**What it means:** Simulated result. About 58 to 60% of findings are fixed within 30 days with no change between months, because the simulation holds speed constant. The value here is the method: incomplete months stay blank.

<details><summary>Show the SQL</summary>

```sql
SELECT to_char(date_trunc('month', found_on), 'YYYY-MM') AS found_month, count(*) AS findings,
       round(100.0 * count(*) FILTER (WHERE remediated_on - found_on <= 14) / count(*), 1) AS fixed_14d_pct,
       CASE WHEN bool_and(date '2024-06-16' - found_on >= 30) THEN round(100.0 * count(*) FILTER (WHERE remediated_on - found_on <= 30) / count(*), 1) END AS fixed_30d_pct,
       CASE WHEN bool_and(date '2024-06-16' - found_on >= 60) THEN round(100.0 * count(*) FILTER (WHERE remediated_on - found_on <= 60) / count(*), 1) END AS fixed_60d_pct
FROM core.asset_vulnerabilities WHERE found_on >= '2023-12-01' AND found_on < '2024-06-01'
GROUP BY date_trunc('month', found_on) ORDER BY 1;
```

</details>

### Q34. Incident rate by department

**Business question:** Which departments have more incidents than their size explains?

**SQL logic:** Totals mainly reflect department size, so incidents are divided by assets. The index compares each department with the overall rate (100).

**Uses:** Rate per 100 assets, index against the overall average, LEFT JOIN. **Data:** Real incidents, modelled departments.

| department_name | assets | incidents | per_100_assets | index_vs_average |
|---|---:|---:|---:|---:|
| Customer Support | 1301 | 3319 | 255 | 139 |
| Legal and Compliance | 375 | 751 | 200 | 109 |
| Research and Development | 1158 | 2204 | 190 | 103 |
| Human Resources | 579 | 1088 | 188 | 102 |
| Marketing | 723 | 1341 | 185 | 101 |
| Finance | 928 | 1713 | 185 | 100 |
| Operations | 1202 | 2113 | 176 | 96 |
| Facilities | 309 | 537 | 174 | 94 |
| IT Operations | 1397 | 2368 | 170 | 92 |
| Executive Office | 200 | 333 | 167 | 91 |
| Sales | 1636 | 2444 | 149 | 81 |
| Procurement | 309 | 400 | 129 | 70 |

**What it means:** Do not act on this result. Departments were assigned at random, so differences come from which department happened to receive a noisy device. It shows how one device can distort a rate.

<details><summary>Show the SQL</summary>

```sql
WITH dept AS (
    SELECT d.department_name, count(DISTINCT a.asset_id) AS assets, count(v.incident_id) AS incidents
    FROM core.departments d JOIN core.assets a USING (department_id) LEFT JOIN rpt.v_incident v USING (asset_id) GROUP BY 1)
SELECT department_name, assets, incidents, round(100.0 * incidents / assets) AS per_100_assets,
       round(100.0 * (1.0 * incidents / assets) / (SUM(incidents) OVER () / SUM(assets) OVER ())) AS index_vs_average
FROM dept ORDER BY index_vs_average DESC;
```

</details>


## Investigation, quality and noise reduction

File: `sql/analysis/05_investigation_and_quality.sql`

### Q35. Full timeline of one incident

**Business question:** What happened in this incident, in order?

**SQL logic:** Alerts, handling steps and status changes are stacked into one list and sorted by time. This query feeds the drill-through page. The example is the critical confirmed incident with between 10 and 14 alerts and the most alert categories.

**Uses:** UNION ALL of three sources, window MIN, subquery to pick the case. **Data:** Real alerts, modelled workflow.

| at_utc | source | what | hours_since_start |
|---|---|---|---:|
| 13 Jun 01:30 | Alert | LateralMovement (detector 544) | 0.0 |
| 13 Jun 01:30 | Status | New | 0.0 |
| 13 Jun 01:41 | Status | Acknowledged | 0.2 |
| 13 Jun 01:41 | Step | Analyst Assigned to SOC-026 | 0.2 |
| 13 Jun 01:46 | Step | Escalated to L3 | 0.3 |
| 13 Jun 01:46 | Step | Analyst Assigned to SOC-007 | 0.3 |
| 13 Jun 01:48 | Status | Investigating | 0.3 |
| 13 Jun 02:04 | Alert | Execution (detector 211) | 0.6 |
| 13 Jun 02:52 | Alert | Malware (detector 160) | 1.4 |
| 13 Jun 03:03 | Step | Evidence Reviewed | 1.6 |
| 13 Jun 04:47 | Alert | LateralMovement (detector 544) | 3.3 |
| 13 Jun 05:32 | Status | Contained | 4.0 |
| 13 Jun 05:32 | Step | Containment Action | 4.0 |
| 13 Jun 05:34 | Alert | Execution (detector 211) | 4.1 |
| 13 Jun 05:37 | Step | Client Notified | 4.1 |
| 13 Jun 05:53 | Alert | DefenseEvasion (detector 1200) | 4.4 |
| 13 Jun 07:15 | Alert | Execution (detector 1550) | 5.7 |
| 13 Jun 07:19 | Alert | Persistence (detector 637) | 5.8 |
| 13 Jun 07:24 | Step | Eradication Action | 5.9 |
| 13 Jun 07:45 | Alert | Execution (detector 901) | 6.2 |
| 13 Jun 08:19 | Alert | LateralMovement (detector 544) | 6.8 |
| 13 Jun 08:20 | Alert | Execution (detector 211) | 6.8 |
| 13 Jun 08:55 | Alert | Execution (detector 211) | 7.4 |
| 13 Jun 09:16 | Step | Recovery Action | 7.8 |
| 13 Jun 10:11 | Status | Resolved | 8.7 |
| 15 Jun 05:58 | Status | Closed | 52.5 |

**What it means:** The alerts are real and the response steps are simulated. New alerts kept arriving after containment, moving through execution, defence evasion and persistence. This is the view the drill-through page will show.

<details><summary>Show the SQL</summary>

```sql
WITH pick AS (
    SELECT v.incident_id FROM rpt.v_incident v JOIN core.incident_alerts a USING (incident_id)
    WHERE v.is_confirmed AND v.severity = 'Critical' AND v.resolved_at IS NOT NULL
    GROUP BY 1 HAVING count(*) BETWEEN 10 AND 14 ORDER BY count(DISTINCT a.category_id) DESC, 1 LIMIT 1
), line AS (
    SELECT a.alert_at AS at, 'Alert' AS source, c.category_name || ' (detector ' || a.detector_id || ')' AS what
    FROM core.incident_alerts a JOIN core.threat_categories c USING (category_id) WHERE a.incident_id = (SELECT incident_id FROM pick)
    UNION ALL
    SELECT e.event_at, 'Step', concat_ws(' ', e.event_type, NULLIF('to ' || e.new_value, 'to ')) FROM core.incident_events e WHERE e.incident_id = (SELECT incident_id FROM pick)
    UNION ALL
    SELECT h.changed_at, 'Status', h.to_status FROM core.incident_status_history h WHERE h.incident_id = (SELECT incident_id FROM pick)
)
SELECT to_char(at, 'DD Mon HH24:MI') AS at_utc, source, what,
       round((EXTRACT(epoch FROM at - min(at) OVER ()) / 3600)::numeric, 1) AS hours_since_start
FROM line ORDER BY at, source, what;
```

</details>

### Q36. How much do shared alerts inflate the totals?

**Business question:** Which clients' alert counts are overstated?

**SQL logic:** The same alert can sit in several incidents. Counting rows counts it several times. The difference from the distinct count is the error a simple report would make.

**Uses:** COUNT(*) against COUNT(DISTINCT), window over an aggregate, HAVING. **Data:** Real.

| organization_name | alert_rows | real_alerts | overstated_pct | rnk |
|---|---:|---:|---:|---:|
| Client 0007 | 2253 | 954 | 136.2 | 1 |
| Client 0005 | 2480 | 1107 | 124.0 | 2 |
| Client 0011 | 1397 | 701 | 99.3 | 3 |
| Client 0019 | 1969 | 1054 | 86.8 | 4 |
| Client 0026 | 1317 | 727 | 81.2 | 5 |
| Client 0022 | 1536 | 903 | 70.1 | 6 |
| Client 0001 | 720 | 433 | 66.3 | 7 |
| Client 0010 | 1040 | 632 | 64.6 | 8 |

**What it means:** For Client 0007, counting alert rows gives 2,253 when there are only 954 real alerts, an overstatement of 136%. Any alert total must use distinct IDs.

<details><summary>Show the SQL</summary>

```sql
SELECT organization_name, count(*) AS alert_rows, count(DISTINCT a.source_alert_id) AS real_alerts,
       round(100.0 * (count(*) - count(DISTINCT a.source_alert_id)) / count(DISTINCT a.source_alert_id), 1) AS overstated_pct,
       RANK() OVER (ORDER BY 1.0 * count(*) / count(DISTINCT a.source_alert_id) DESC) AS rnk
FROM core.incident_alerts a JOIN rpt.v_incident v USING (incident_id)
GROUP BY 1 HAVING count(DISTINCT a.source_alert_id) >= 200 ORDER BY rnk LIMIT 8;
```

</details>

### Q37. Would muting noisy devices have been safe?

**Business question:** If we had muted devices that produced only noise in week 1, what would we have missed in week 2?

**SQL logic:** The rule is learned from week 1 only: at least 10 graded incidents and none confirmed. It is then judged on week 2, which it has not seen. Testing on the same data that built the rule would always look perfect.

**Uses:** Out-of-sample test, chained CTEs, LEFT JOIN, conditional aggregation. **Data:** Real.

| devices_muted | week_2_incidents | would_be_muted | workload_cut_pct | confirmed_missed | confirmed_in_week_2 |
|---:|---:|---:|---:|---:|---:|
| 68 | 19950 | 1568 | 7.9 | 1 | 3520 |

**What it means:** Muting 68 devices would have cut week 2 by 1,568 incidents (7.9%) and missed one confirmed incident out of 3,520. This is a small, very safe first step.

<details><summary>Show the SQL</summary>

```sql
WITH rule AS (
    SELECT asset_id FROM rpt.v_incident WHERE week_no = 1 AND asset_id IS NOT NULL
    GROUP BY 1 HAVING count(triage_grade) >= 10 AND count(*) FILTER (WHERE is_confirmed) = 0
)
SELECT (SELECT count(*) FROM rule) AS devices_muted, count(*) AS week_2_incidents,
       count(r.asset_id) AS would_be_muted, round(100.0 * count(r.asset_id) / count(*), 1) AS workload_cut_pct,
       count(*) FILTER (WHERE r.asset_id IS NOT NULL AND v.is_confirmed) AS confirmed_missed,
       count(*) FILTER (WHERE v.is_confirmed) AS confirmed_in_week_2
FROM rpt.v_incident v LEFT JOIN rule r USING (asset_id) WHERE v.week_no = 2;
```

</details>

### Q38. Would tuning detectors per client have been safe?

**Business question:** Can we tune by detector and client pair instead of by device?

**SQL logic:** A pair is tuned if it had at least 20 graded incidents in week 1 and none was confirmed. A week 2 incident is removed only if every detector in it was tuned for that client, which the double NOT EXISTS checks. One untuned detector is enough to keep the incident.

**Uses:** Out-of-sample test, NOT EXISTS, relational division, composite key join. **Data:** Real.

| pairs_tuned | week_2_incidents | would_be_removed | workload_cut_pct | confirmed_missed | confirmed_in_week_2 | analyst_incidents_saved |
|---:|---:|---:|---:|---:|---:|---:|
| 152 | 19950 | 10715 | 53.7 | 35 | 3520 | 6369 |

**What it means:** The strongest finding. Tuning 152 detector and client pairs would have removed 53.7% of week 2 incidents and missed 35 of 3,520 confirmed ones (1.0%). Two of the 35 were high severity in our model. These incidents should be closed automatically with regular sampling, not deleted. Two weeks is also a short test.

<details><summary>Show the SQL</summary>

```sql
WITH pairs AS (
    SELECT DISTINCT v.organization_id, a.detector_id, v.incident_id, v.week_no, v.is_confirmed, v.triage_grade
    FROM core.incident_alerts a JOIN rpt.v_incident v USING (incident_id)
), rule AS MATERIALIZED (
    SELECT organization_id, detector_id FROM pairs WHERE week_no = 1
    GROUP BY 1, 2 HAVING count(triage_grade) >= 20 AND count(*) FILTER (WHERE is_confirmed) = 0
), judged AS (
    SELECT v.*, NOT EXISTS (
        SELECT 1 FROM core.incident_alerts a WHERE a.incident_id = v.incident_id
          AND NOT EXISTS (SELECT 1 FROM rule r WHERE r.organization_id = v.organization_id AND r.detector_id = a.detector_id)) AS removed
    FROM rpt.v_incident v WHERE v.week_no = 2
)
SELECT (SELECT count(*) FROM rule) AS pairs_tuned, count(*) AS week_2_incidents,
       count(*) FILTER (WHERE removed) AS would_be_removed, round(100.0 * count(*) FILTER (WHERE removed) / count(*), 1) AS workload_cut_pct,
       count(*) FILTER (WHERE removed AND is_confirmed) AS confirmed_missed,
       count(*) FILTER (WHERE is_confirmed) AS confirmed_in_week_2,
       count(*) FILTER (WHERE removed AND handling_mode = 'Analyst') AS analyst_incidents_saved
FROM judged;
```

</details>
