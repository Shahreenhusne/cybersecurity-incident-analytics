# Phase 4: Power BI report and DAX

The report is stored as a Power BI project (PBIP). This is Microsoft's text format, so GitHub can show every change to a measure or a visual.

| Folder | Contents |
|---|---|
| `powerbi/SOC Analytics.pbip` | Open this file |
| `powerbi/SOC Analytics.SemanticModel` | Tables, relationships and DAX measures (TMDL files) |
| `powerbi/SOC Analytics.Report` | Pages, visuals, bookmarks and theme (JSON files) |

## Open it

1. Install PostgreSQL and build the database as described in [03_data_preparation.md](03_data_preparation.md).
2. Install the latest Power BI Desktop. Older versions may refuse the file format.
3. Keep the project in a short folder such as `C:\soc`, because Windows limits path length. Open `powerbi/SOC Analytics.pbip`.
4. Press **Refresh**. Enter your PostgreSQL user name and password on the **Database** tab when asked. If Power BI offers an unencrypted connection, accept it only for a database on your own computer.
5. If your server is not `localhost` or your database is not `soc_analytics`, change them under **Transform data > Edit parameters**.
6. Compare a few numbers with the check table below.

## Data model

![Power BI data model](images/power_bi_model.png)

- **Star schema.** Seven dimensions filter the incident table. All relationships are one to many and filter in one direction.
- **Detail tables hang below the incident.** One incident can have several detectors, techniques and indicators. Keeping them in separate tables stops incidents from being counted twice.
- **Two dates, one date table.** The detection date is active. The resolution date is inactive and is switched on with `USERELATIONSHIP` where needed.
- **Unknown rows.** Incidents without a device or analyst point to a named "unknown" row, so they stay visible.
- **Rules live in SQL.** SLA outcome, breach cause, recurrence and the noise rule are calculated once in `sql/08_star_schema.sql`. DAX only aggregates them, so SQL and Power BI cannot disagree on the definition.

## Pages

| Page | What it answers | Features |
|---|---|---|
| SOC Executive Overview | How busy are we, and are contracts met? | KPI cards, trend with a metric slicer, dynamic title and headline, coloured SLA matrix, chart or table bookmark |
| Threat Intelligence Analysis | What attacks clients, and which detectors create noise? | Outcome by category, MITRE techniques, detector table with red and amber rules, shared indicators |
| Incident Response Performance | Where is time lost? | Backlog line, time by status, breach causes, pick-up by shift, fair analyst comparison, team or work list bookmark |
| Asset and Vulnerability Analysis | What should be fixed first? | Busiest devices with data bars, repeat rate, open weaknesses, patch priority score |
| Incident Investigation | What happened in this incident? | Searchable incident list, timeline, drill-through from any incident, client, category or device |
| Tooltip (hidden) | Quick context | Appears when you point at an incident chart |

The Week, Client, Service tier and Severity slicers are synchronised across the first four pages. "(simulated)" in a title marks modelled data.

## Check the numbers

These values were calculated in SQL. Set the slicers as shown and compare. A difference means a filter is set or the refresh did not finish.

| Measure | No filter | Week 2 | Gold tier | Critical severity |
|---|---:|---:|---:|---:|
| Incidents | 41,085 | 19,950 | 12,996 | 435 |
| Confirmed % | 18.3% | 17.7% | 13.2% | 41.2% |
| False Positive % | 26.5% | 26.4% | 29.6% | 24.9% |
| MTTD Hours | 5.4 | 5.2 | 6.3 | 8.4 |
| MTTA Minutes | 153 | 94 | 78 | 14 |
| MTTR Hours | 47.8 | 41.2 | 42.9 | 18.1 |
| Median Resolve Hours | 39.2 | 35.7 | 33.3 | 8.6 |
| P90 Resolve Hours | 91.1 | 78.2 | 83.3 | 36.9 |
| SLA Compliance % | 94.4% | 95.6% | 90.8% | 52.9% |
| SLA Breaches | 1,266 | 443 | 663 | 205 |
| Backlog | 1,075 | 1,075 | 273 | 5 |
| Recurrence Rate % | 22.5% | 22.5% | 31.7% | 14.7% |
| Devices With Incidents | 7,402 | 4,127 | 2,669 | 252 |
| Workload Reduction % | 53.7% | 53.7% | 65.9% | 23.3% |
| Confirmed Missed | 35 | 35 | 13 | 0 |

Also check: Incident Growth % is -5.6% with no filter and -3.4% for Gold. Top 10% Device Share is 49.6%. Open Findings is 3,120.

Two results need care:

- **MTTR looks better in week 2** partly because slow incidents from that week are still open and not in the average yet.
- **Backlog here differs slightly from SQL query Q20 on days before the end.** Q20 follows every reopening. This measure counts an incident as open until its final resolution. Both end at 1,075.

## DAX measures

62 measures in one table, grouped into folders. **Data** shows whether a measure describes real incidents or the simulated workflow.

### Volume

**Incidents** (real)

```dax
Incidents =
COUNTROWS ( 'Incident' )
```

- How it works: Counts rows of the incident table, one per incident.
- Business use: The base for almost every other measure.

**Confirmed Incidents** (real)

```dax
Confirmed Incidents =
CALCULATE ( [Incidents], KEEPFILTERS ( 'Incident'[Triage Grade] = "True Positive" ) )
```

- How it works: Counts true positives. KEEPFILTERS respects a grade already chosen on the page instead of replacing it.
- Business use: Shows real attacks, not alert noise.

**False Positives** (real)

```dax
False Positives =
CALCULATE ( [Incidents], KEEPFILTERS ( 'Incident'[Triage Grade] = "False Positive" ) )
```

- How it works: Counts incidents that analysts graded as false.
- Business use: Size of the wasted effort.

**Graded Incidents** (real)

```dax
Graded Incidents =
CALCULATE ( [Incidents], KEEPFILTERS ( 'Incident'[Triage Grade] <> "Not graded" ) )
```

- How it works: Counts incidents that have a grade.
- Business use: The correct base for quality rates.

**Incident Share %** (simulated)

```dax
Incident Share % =
DIVIDE ( [Incidents], CALCULATE ( [Incidents], ALLSELECTED ( 'Severity' ) ) )
```

- How it works: Divides by the total of all severities still selected on the page.
- Business use: Severity distribution.

**Latest Week Incidents** (real)

```dax
Latest Week Incidents =
VAR LatestWeek = MAX ( 'Date'[Week No] )
RETURN
    CALCULATE ( [Incidents], KEEPFILTERS ( 'Date'[Week No] = LatestWeek ) )
```

- How it works: Finds the latest week in view and counts only that week.
- Business use: The current side of the growth calculation.

**Previous Week Incidents** (real)

```dax
Previous Week Incidents =
VAR LatestWeek = MAX ( 'Date'[Week No] )
VAR SameWeekdays =
    CALCULATETABLE ( VALUES ( 'Date'[Weekday No] ), KEEPFILTERS ( 'Date'[Week No] = LatestWeek ) )
RETURN
    CALCULATE (
        [Incidents],
        REMOVEFILTERS ( 'Date' ),
        'Date'[Week No] = LatestWeek - 1,
        SameWeekdays
    )
```

- How it works: Clears the date filter, moves back one week and keeps the same weekdays. A single day is therefore compared with the same day last week.
- Business use: A fair comparison that ignores the weekend dip.

**Incident Growth %** (real)

```dax
Incident Growth % =
VAR Previous = [Previous Week Incidents]
RETURN
    DIVIDE ( [Latest Week Incidents] - Previous, Previous )
```

- How it works: Change against the previous week. DIVIDE returns blank for week 1, which has nothing before it.
- Business use: Shows whether demand is rising.

**Running Total Incidents** (real)

```dax
Running Total Incidents =
VAR LastDay = MAX ( 'Date'[Date] )
RETURN
    CALCULATE ( [Incidents], FILTER ( ALLSELECTED ( 'Date' ), 'Date'[Date] <= LastDay ) )
```

- How it works: Counts every selected day up to the current one.
- Business use: Cumulative workload over the period.

### Alert quality

**Confirmed %** (real)

```dax
Confirmed % =
DIVIDE ( [Confirmed Incidents], [Graded Incidents] )
```

- How it works: Confirmed incidents divided by graded incidents.
- Business use: How often an alert is worth the time.

**False Positive %** (real)

```dax
False Positive % =
DIVIDE ( [False Positives], [Graded Incidents] )
```

- How it works: False positives divided by graded incidents.
- Business use: Detection quality. Lower is better.

**Alerts per Incident** (real)

```dax
Alerts per Incident =
AVERAGE ( 'Incident'[Alert Count] )
```

- How it works: Average number of alerts grouped into one incident.
- Business use: Shows how complex incidents are.

### Response time

**MTTD Hours** (simulated)

```dax
MTTD Hours =
CALCULATE ( AVERAGE ( 'Incident'[Detect Hours] ), KEEPFILTERS ( 'Incident'[Triage Grade] = "True Positive" ) )
```

- How it works: Mean time to detect: average hours from the start of the activity to detection. Confirmed incidents only. AVERAGE skips unknown start times.
- Business use: How long attackers go unseen.

**MTTA Minutes** (simulated)

```dax
MTTA Minutes =
CALCULATE ( AVERAGE ( 'Incident'[Ack Minutes] ), KEEPFILTERS ( 'Incident'[Handling Mode] = "Analyst" ) )
```

- How it works: Mean time to acknowledge: average minutes until an analyst picks the ticket up.
- Business use: Tests whether staffing matches demand.

**Median Ack Minutes** (simulated)

```dax
Median Ack Minutes =
CALCULATE ( MEDIAN ( 'Incident'[Ack Minutes] ), KEEPFILTERS ( 'Incident'[Handling Mode] = "Analyst" ) )
```

- How it works: The middle pick-up time. Not affected by a few extreme waits.
- Business use: Typical experience of a client.

**MTTR Hours** (simulated)

```dax
MTTR Hours =
CALCULATE (
    AVERAGE ( 'Incident'[Resolve Hours] ),
    KEEPFILTERS ( 'Incident'[Triage Grade] = "True Positive" ),
    KEEPFILTERS ( 'Incident'[Handling Mode] = "Analyst" )
)
```

- How it works: Mean time to resolve: average hours from detection to resolution, for confirmed incidents handled by analysts. Playbooks close in minutes and would flatter it.
- Business use: The headline response KPI.

**Median Resolve Hours** (simulated)

```dax
Median Resolve Hours =
CALCULATE (
    MEDIAN ( 'Incident'[Resolve Hours] ),
    KEEPFILTERS ( 'Incident'[Triage Grade] = "True Positive" ),
    KEEPFILTERS ( 'Incident'[Handling Mode] = "Analyst" )
)
```

- How it works: The middle resolution time, on the same incidents as MTTR.
- Business use: A big gap to MTTR means a few very slow cases.

**P90 Resolve Hours** (simulated)

```dax
P90 Resolve Hours =
CALCULATE (
    PERCENTILE.INC ( 'Incident'[Resolve Hours], 0.9 ),
    KEEPFILTERS ( 'Incident'[Triage Grade] = "True Positive" ),
    KEEPFILTERS ( 'Incident'[Handling Mode] = "Analyst" )
)
```

- How it works: Nine out of ten incidents are resolved within this time.
- Business use: A realistic promise to clients.

**Pick-up In Target %** (simulated)

```dax
Pick-up In Target % =
VAR InTarget = CALCULATE ( [Incidents], KEEPFILTERS ( 'Incident'[Pick-up Outcome] = "In target" ) )
VAR Late = CALCULATE ( [Incidents], KEEPFILTERS ( 'Incident'[Pick-up Outcome] = "Late" ) )
RETURN
    DIVIDE ( InTarget, InTarget + Late )
```

- How it works: Share of picked-up incidents that met their pick-up target.
- Business use: Finds the days and shifts where the queue was too long.

**Status Hours** (simulated)

```dax
Status Hours =
CALCULATE (
    SUM ( 'Status Time'[Hours In Status] ),
    KEEPFILTERS ( NOT 'Status Time'[Status] IN { "Resolved", "Closed" } ),
    KEEPFILTERS ( 'Incident'[Handling Mode] = "Analyst" )
)
```

- How it works: Total hours incidents spent in each open status. Time after resolution is left out.
- Business use: Finds the stage that consumes the time.

**Status Time %** (simulated)

```dax
Status Time % =
DIVIDE ( [Status Hours], CALCULATE ( [Status Hours], ALLSELECTED ( 'Status Time' ) ) )
```

- How it works: One status as a share of all open time.
- Business use: Shows where improvement would matter most.

**Analyst Time Index** (simulated)

```dax
Analyst Time Index =
VAR Actual =
    CALCULATE ( SUM ( 'Incident'[Resolve Hours] ), KEEPFILTERS ( 'Incident'[Handling Mode] = "Analyst" ) )
VAR Expected =
    SUMX (
        SUMMARIZE ( 'Incident', 'Severity'[Severity], 'Incident'[Triage Grade] ),
        VAR Cases =
            CALCULATE ( COUNT ( 'Incident'[Resolve Hours] ), KEEPFILTERS ( 'Incident'[Handling Mode] = "Analyst" ) )
        VAR PeerAverage =
            CALCULATE (
                AVERAGE ( 'Incident'[Resolve Hours] ),
                KEEPFILTERS ( 'Incident'[Handling Mode] = "Analyst" ),
                REMOVEFILTERS ( 'Analyst' )
            )
        RETURN
            Cases * PeerAverage
    )
RETURN
    DIVIDE ( Actual, Expected )
```

- How it works: Actual hours divided by the hours the whole team would need for the same mix of severity and grade. SUMX walks through each combination, and REMOVEFILTERS brings in the team average. 1.00 is as expected, 1.20 is 20% slower.
- Business use: A fair comparison that does not punish people who take hard cases.

### SLA

**SLA Met** (simulated)

```dax
SLA Met =
CALCULATE (
    [Incidents],
    KEEPFILTERS ( 'Incident'[SLA Outcome] = "Met" ),
    KEEPFILTERS ( 'Incident'[Handling Mode] = "Analyst" )
)
```

- How it works: Analyst incidents resolved within the target.
- Business use: The numerator of compliance.

**SLA Breaches** (simulated)

```dax
SLA Breaches =
CALCULATE (
    [Incidents],
    KEEPFILTERS ( 'Incident'[SLA Outcome] = "Breached" ),
    KEEPFILTERS ( 'Incident'[Handling Mode] = "Analyst" )
)
```

- How it works: Analyst incidents resolved late, or still open and already late.
- Business use: Contract risk. Leaving out open late cases would hide the worst ones.

**SLA Compliance %** (simulated)

```dax
SLA Compliance % =
DIVIDE ( [SLA Met], [SLA Met] + [SLA Breaches] )
```

- How it works: Met divided by all judged incidents. Open incidents still in time are in neither side.
- Business use: The main contract KPI.

**SLA Target %** (simulated)

```dax
SLA Target % =
0.95
```

- How it works: A fixed management target, kept in one place.
- Business use: Reference line and colour rule.

**SLA Gap** (simulated)

```dax
SLA Gap =
IF ( NOT ISBLANK ( [SLA Compliance %] ), [SLA Compliance %] - [SLA Target %] )
```

- How it works: Percentage points above or below target. Stays blank where there is nothing to judge.
- Business use: Shows how far each tier is from target.

**Breach Share %** (simulated)

```dax
Breach Share % =
DIVIDE ( [SLA Breaches], CALCULATE ( [SLA Breaches], ALLSELECTED ( 'Incident'[Breach Cause] ) ) )
```

- How it works: One cause as a share of all breaches.
- Business use: Tells management which cause to fix first.

### Backlog

**Backlog** (simulated)

```dax
Backlog =
VAR LastDay = MAX ( 'Date'[Date] )
RETURN
    CALCULATE (
        [Incidents],
        REMOVEFILTERS ( 'Date' ),
        'Incident'[Detected Date] <= LastDay,
        ISBLANK ( 'Incident'[Resolved Date] ) || 'Incident'[Resolved Date] > LastDay
    )
```

- How it works: Incidents detected by the end of the last day in view and not finally resolved by then. REMOVEFILTERS is needed so older incidents are still counted.
- Business use: A point-in-time figure. It must never be added across days.

**Resolved Incidents** (simulated)

```dax
Resolved Incidents =
CALCULATE (
    [Incidents],
    USERELATIONSHIP ( 'Incident'[Resolved Date], 'Date'[Date] ),
    NOT ISBLANK ( 'Incident'[Resolved Date] )
)
```

- How it works: Counts by the day an incident was resolved, using the inactive relationship to the date table.
- Business use: Daily output of the SOC.

**Net Backlog Change** (simulated)

```dax
Net Backlog Change =
[Incidents] - [Resolved Incidents]
```

- How it works: New incidents minus resolved incidents.
- Business use: Positive means the queue is growing.

### Recurrence

**Recurrence Tested** (real)

```dax
Recurrence Tested =
CALCULATE ( [Incidents], KEEPFILTERS ( 'Incident'[Recurrence] <> "Not tested" ) )
```

- How it works: Confirmed week 2 incidents with a known device. Only these have a full week before them to check.
- Business use: The base for the recurrence rate.

**Repeat Incidents** (real)

```dax
Repeat Incidents =
CALCULATE ( [Incidents], KEEPFILTERS ( 'Incident'[Recurrence] = "Repeat" ) )
```

- How it works: Tested incidents where the same device had the same confirmed threat 1 to 7 days earlier.
- Business use: Threats that were not fully removed.

**Recurrence Rate %** (real)

```dax
Recurrence Rate % =
DIVIDE ( [Repeat Incidents], [Recurrence Tested] )
```

- How it works: Repeats divided by tested incidents.
- Business use: Measures the quality of the fix, not its speed.

### Threats

**Detector Incidents** (real)

```dax
Detector Incidents =
DISTINCTCOUNT ( 'Incident Detector'[Incident Key] )
```

- How it works: Distinct incidents a detector took part in. Totals stay correct when an incident has several detectors.
- Business use: Volume created by each detector.

**Detector False Positives** (real)

```dax
Detector False Positives =
CALCULATE ( [Detector Incidents], KEEPFILTERS ( 'Incident'[Triage Grade] = "False Positive" ) )
```

- How it works: False positives that involve the detector.
- Business use: Ranks detectors by the noise they create.

**Detector False Positive %** (real)

```dax
Detector False Positive % =
DIVIDE (
    [Detector False Positives],
    CALCULATE ( [Detector Incidents], KEEPFILTERS ( 'Incident'[Triage Grade] <> "Not graded" ) )
)
```

- How it works: Share of the detector's graded incidents that were false.
- Business use: Shows which detectors need tuning.

**Detector Share of False Positives %** (real)

```dax
Detector Share of False Positives % =
DIVIDE ( [Detector False Positives], [False Positives] )
```

- How it works: The detector filter does not reach the incident table, so the denominator stays at all false positives.
- Business use: How much noise would go if this detector were fixed.

**Detector Clients** (real)

```dax
Detector Clients =
CALCULATE (
    DISTINCTCOUNT ( 'Incident'[Client Key] ),
    CROSSFILTER ( 'Incident Detector'[Incident Key], 'Incident'[Incident Key], BOTH )
)
```

- How it works: Clients where the detector fired. CROSSFILTER turns on two-way filtering for this measure only, which avoids a permanent two-way relationship.
- Business use: Shows whether a problem is local or global.

**Technique Incidents** (real)

```dax
Technique Incidents =
CALCULATE (
    DISTINCTCOUNT ( 'Incident Technique'[Incident Key] ),
    KEEPFILTERS ( 'Incident'[Triage Grade] = "True Positive" )
)
```

- How it works: Confirmed incidents tagged with a MITRE technique.
- Business use: Shows how clients are really attacked.

**Indicator Clients** (real)

```dax
Indicator Clients =
DISTINCTCOUNT ( 'Incident Indicator'[Indicator Client Key] )
```

- How it works: Number of clients where a shared indicator was seen.
- Business use: Finds threats that cross clients.

**Indicator Incidents** (real)

```dax
Indicator Incidents =
DISTINCTCOUNT ( 'Incident Indicator'[Incident Key] )
```

- How it works: Distinct incidents that contain the indicator.
- Business use: How active the indicator is.

**Indicator Confirmed %** (real)

```dax
Indicator Confirmed % =
DIVIDE (
    CALCULATE ( [Indicator Incidents], KEEPFILTERS ( 'Incident'[Triage Grade] = "True Positive" ) ),
    [Indicator Incidents]
)
```

- How it works: Share of those incidents that were confirmed.
- Business use: Prevents blocking a common harmless file only because it is widespread.

### Assets and vulnerabilities

**Devices With Incidents** (real)

```dax
Devices With Incidents =
CALCULATE ( DISTINCTCOUNT ( 'Incident'[Asset Key] ), KEEPFILTERS ( 'Incident'[Asset Key] <> -1 ) )
```

- How it works: Distinct devices, without the "no device" row.
- Business use: Number of devices that need attention.

**Device Incidents** (real)

```dax
Device Incidents =
CALCULATE ( [Incidents], KEEPFILTERS ( 'Incident'[Asset Key] <> -1 ) )
```

- How it works: Incidents with a known device.
- Business use: Coverage of the asset page.

**Top 10% Device Share** (real)

```dax
Top 10% Device Share =
VAR Devices =
    ADDCOLUMNS (
        FILTER ( VALUES ( 'Incident'[Asset Key] ), 'Incident'[Asset Key] <> -1 ),
        "@Incidents", [Incidents]
    )
VAR TopCount = ROUNDUP ( COUNTROWS ( Devices ) * 0.1, 0 )
VAR TopDevices = TOPN ( TopCount, Devices, [@Incidents], DESC, 'Incident'[Asset Key], ASC )
RETURN
    DIVIDE ( SUMX ( TopDevices, [@Incidents] ), SUMX ( Devices, [@Incidents] ) )
```

- How it works: Builds a table of devices with their incident counts, keeps the busiest 10% and divides by the total. The key breaks ties so the result is stable.
- Business use: Shows whether fixing a few devices would remove much of the load.

**Open Findings** (simulated)

```dax
Open Findings =
CALCULATE ( COUNTROWS ( 'Vulnerability' ), KEEPFILTERS ( 'Vulnerability'[Finding Status] = "Open" ) )
```

- How it works: Exploited weaknesses found and not yet fixed.
- Business use: Size of the patching backlog.

**Devices Exposed** (simulated)

```dax
Devices Exposed =
CALCULATE ( DISTINCTCOUNT ( 'Vulnerability'[Asset Key] ), KEEPFILTERS ( 'Vulnerability'[Finding Status] = "Open" ) )
```

- How it works: Devices with at least one open finding.
- Business use: How widely the risk is spread.

**Open Over 30 Days** (simulated)

```dax
Open Over 30 Days =
CALCULATE ( [Open Findings], KEEPFILTERS ( 'Vulnerability'[Days Open] > 30 ) )
```

- How it works: Open findings older than 30 days.
- Business use: Overdue patching.

**Open Ransomware Findings** (simulated)

```dax
Open Ransomware Findings =
CALCULATE ( [Open Findings], KEEPFILTERS ( 'Vulnerability'[Ransomware Linked] = "Yes" ) )
```

- How it works: Open findings that CISA links to ransomware campaigns.
- Business use: The findings to patch first.

**Patch Priority Score** (simulated)

```dax
Patch Priority Score =
VAR Findings = [Open Findings]
VAR CriticalityPoints = ( 5 - SELECTEDVALUE ( 'Asset'[Criticality No] ) ) * 10
VAR ExposurePoints = IF ( SELECTEDVALUE ( 'Asset'[Exposure] ) = "Internet facing", 20, 0 )
VAR IncidentPoints = MIN ( [Confirmed Incidents] + 0, 5 ) * 5
RETURN
    IF (
        HASONEVALUE ( 'Asset'[Asset] ) && Findings > 0,
        CriticalityPoints + ExposurePoints + Findings * 5 + [Open Ransomware Findings] * 10 + IncidentPoints
    )
```

- How it works: The same points as SQL query Q32. It is blank for totals, because adding scores of different devices has no meaning.
- Business use: One ordered patch list that combines weakness, exposure and real attacks.

### Noise reduction

**Rule-Tested Incidents** (real)

```dax
Rule-Tested Incidents =
CALCULATE ( [Incidents], KEEPFILTERS ( 'Incident'[Noise Rule] <> "Used to learn the rule" ) )
```

- How it works: Week 2 incidents. Week 1 was used to learn the rule, so it cannot also be used to judge it.
- Business use: An honest base for the test.

**Closable Incidents** (real)

```dax
Closable Incidents =
CALCULATE ( [Incidents], KEEPFILTERS ( 'Incident'[Noise Rule] = "Would be closed" ) )
```

- How it works: Week 2 incidents where every detector had a record of only noise at that client in week 1.
- Business use: Work that could be removed.

**Workload Reduction %** (real)

```dax
Workload Reduction % =
DIVIDE ( [Closable Incidents], [Rule-Tested Incidents] )
```

- How it works: Closable incidents as a share of week 2.
- Business use: The main business case of the project.

**Confirmed Missed** (real)

```dax
Confirmed Missed =
CALCULATE ( [Confirmed Incidents], KEEPFILTERS ( 'Incident'[Noise Rule] = "Would be closed" ) )
```

- How it works: Real incidents the rule would have closed by mistake.
- Business use: The cost of the rule. Always show it next to the benefit.

**Missed %** (real)

```dax
Missed % =
DIVIDE (
    [Confirmed Missed],
    CALCULATE ( [Confirmed Incidents], KEEPFILTERS ( 'Incident'[Noise Rule] <> "Used to learn the rule" ) )
)
```

- How it works: Missed incidents as a share of all confirmed incidents in week 2.
- Business use: Lets management decide whether the risk is acceptable.

### Report helpers

**Selected Trend** (real and simulated)

```dax
Selected Trend =
SWITCH (
    SELECTEDVALUE ( 'Trend Metric'[Metric], "Incidents" ),
    "Incidents", [Incidents],
    "Confirmed incidents", [Confirmed Incidents],
    "False positives", [False Positives],
    "Backlog (simulated)", [Backlog],
    "SLA breaches (simulated)", [SLA Breaches]
)
```

- How it works: Returns the measure chosen in the Trend Metric slicer. That table has no relationship to the others.
- Business use: One chart that answers five questions.

**Trend Title** (real and simulated)

```dax
Trend Title =
SELECTEDVALUE ( 'Trend Metric'[Metric], "Incidents" ) & " per day"
```

- How it works: Text that follows the slicer.
- Business use: The chart title always matches its data.

**Headline** (real)

```dax
Headline =
VAR Growth = [Incident Growth %]
VAR GrowthText =
    IF (
        ISBLANK ( Growth ),
        "No earlier week to compare. ",
        "Volume " & IF ( Growth >= 0, "rose ", "fell " ) & FORMAT ( ABS ( Growth ), "0.0%" ) & " against the previous week. "
    )
VAR NoiseText =
    IF (
        ISBLANK ( [Workload Reduction %] ),
        "",
        FORMAT ( [Workload Reduction %], "0.0%" ) & " of week 2 incidents could be closed automatically, missing "
            & FORMAT ( [Confirmed Missed] + 0, "#,0" ) & " confirmed ones."
    )
RETURN
    GrowthText & NoiseText
```

- How it works: Writes a sentence from the current figures, so it changes with the slicers.
- Business use: Gives a manager the message without reading a chart.

**SLA Colour** (simulated)

```dax
SLA Colour =
VAR Result = [SLA Compliance %]
RETURN
    SWITCH (
        TRUE (),
        ISBLANK ( Result ), "#FFFFFF",
        Result >= [SLA Target %], "#CFE8D5",
        Result >= 0.85, "#FBE7B2",
        "#F4C7C3"
    )
```

- How it works: Returns a colour code: green at target, amber from 85%, red below.
- Business use: Conditional formatting that uses the same target as the KPI.

**Noise Colour** (real)

```dax
Noise Colour =
VAR Result = [Detector False Positive %]
RETURN
    SWITCH ( TRUE (), ISBLANK ( Result ), "#FFFFFF", Result >= 0.8, "#F4C7C3", Result >= 0.4, "#FBE7B2", "#FFFFFF" )
```

- How it works: Red from 80% false positives, amber from 40%.
- Business use: Makes noisy detectors stand out.

**Time Index Colour** (simulated)

```dax
Time Index Colour =
VAR Result = [Analyst Time Index]
RETURN
    SWITCH ( TRUE (), ISBLANK ( Result ), "#FFFFFF", Result >= 1.2, "#FBE7B2", Result <= 0.8, "#CFE8D5", "#FFFFFF" )
```

- How it works: Amber when 20% slower than peers, green when 20% faster.
- Business use: Points to where support may help.
