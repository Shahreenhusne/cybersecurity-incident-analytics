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
