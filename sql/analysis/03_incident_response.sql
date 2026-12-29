-- Incident response performance. Workflow columns are modelled.
SET TimeZone = 'UTC';

-- @Q18 Response times: average, median and 90th percentile
-- @data Modelled
-- @uses percentile_cont, conditional aggregation
-- @question How fast is the SOC in the typical case and in the slow case?
-- @logic Confirmed, analyst-handled incidents only. The average is shown beside the median and 90th percentile, because a few long cases pull it up.
-- @finding Simulated result. Critical cases average 18.1 hours but the median is 8.6, because a few run very long. Reporting only the average would make typical performance look twice as slow. Only resolved incidents are counted.
SELECT severity, count(*) AS resolved,
       round(avg(detect_hours)::numeric, 1) AS mttd_hours, round(avg(ack_minutes)::numeric) AS mtta_minutes, round(avg(resolve_hours)::numeric, 1) AS mttr_hours,
       round((percentile_cont(0.5) WITHIN GROUP (ORDER BY resolve_hours))::numeric, 1) AS median_resolve_hours,
       round((percentile_cont(0.9) WITHIN GROUP (ORDER BY resolve_hours))::numeric, 1) AS p90_resolve_hours
FROM rpt.v_incident WHERE is_confirmed AND handling_mode = 'Analyst' AND resolved_at IS NOT NULL
GROUP BY severity, severity_rank ORDER BY severity_rank;

-- @Q19 Where the time goes
-- @data Modelled
-- @uses LEAD, share of total, status-duration analysis
-- @question Which status holds incidents the longest?
-- @logic Each status row holds only its start. LEAD supplies the next change as the end, and the snapshot closes the last row. Time after resolution is not response time, so Resolved and Closed are left out.
-- @finding Simulated result. Investigation takes 83.2% of open time and waiting for pick-up only 7.5%. Faster triage alone would change MTTR very little.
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

-- @Q20 Backlog at the end of each day
-- @data Modelled
-- @uses Event ledger (+1/-1), running total, two-step aggregation
-- @question Is the open workload growing or shrinking?
-- @logic Each status change that opens or closes work becomes +1 or -1, and a running total gives the open count. Reopened incidents add +1 again. Incidents from before 3 June were excluded, so the count starts from zero and the first two days show the system filling up. This avoids comparing every incident with every day.
-- @finding The backlog grows from Monday and is worked down at the weekend. It peaked at 3,298 on 5 June and closed at 1,075. The first two days reflect an empty starting point.
WITH ledger AS (
    SELECT (changed_at AT TIME ZONE 'UTC')::date AS day,
           CASE WHEN to_status IN ('New', 'Reopened') THEN 1 WHEN to_status = 'Resolved' THEN -1 ELSE 0 END AS delta
    FROM core.incident_status_history
), daily AS (
    SELECT day, sum((delta = 1)::int) AS opened, sum((delta = -1)::int) AS resolved, sum(delta) AS net FROM ledger GROUP BY day
)
SELECT day, to_char(day, 'Dy') AS weekday, opened, resolved, net, SUM(net) OVER (ORDER BY day) AS open_at_day_end
FROM daily ORDER BY day;

-- @Q21 Resolution by detection-day cohort
-- @data Modelled
-- @uses Cohort analysis, censoring rule, CASE with NULL
-- @question Are newer incidents being resolved as quickly as older ones?
-- @logic Each detection day is a cohort. A cell is NULL when the cohort has not been watched long enough, because showing a low number there would look like poor performance.
-- @finding Simulated result. Weekend cohorts are slower: about 31 to 33% are resolved within 24 hours, against 37 to 47% on weekdays. Later weekdays are stable, so there is no sign of decline.
SELECT detected_on AS cohort, count(*) AS analyst_incidents,
       CASE WHEN max(snapshot_at) >= (detected_on + 1)::timestamp AT TIME ZONE 'UTC' + interval '24 hours' THEN round(100.0 * count(*) FILTER (WHERE resolve_hours <= 24) / count(*), 1) END AS within_24h_pct,
       CASE WHEN max(snapshot_at) >= (detected_on + 1)::timestamp AT TIME ZONE 'UTC' + interval '48 hours' THEN round(100.0 * count(*) FILTER (WHERE resolve_hours <= 48) / count(*), 1) END AS within_48h_pct,
       CASE WHEN max(snapshot_at) >= (detected_on + 1)::timestamp AT TIME ZONE 'UTC' + interval '72 hours' THEN round(100.0 * count(*) FILTER (WHERE resolve_hours <= 72) / count(*), 1) END AS within_72h_pct
FROM rpt.v_incident WHERE handling_mode = 'Analyst' GROUP BY detected_on ORDER BY detected_on;

-- @Q22 Why SLA breaches happen
-- @data Modelled, with real alert times
-- @uses LEAD, priority CASE, LEFT JOIN to an aggregate, share of total
-- @question Are breaches caused by slow pick-up, waiting, or attacks that keep going?
-- @logic Each breach gets one cause, tested in order: the last real alert came after the deadline; pick-up missed its own target; removing pending time would have met the deadline; otherwise the investigation itself was too long.
-- @finding 60.6% of breaches come from long investigations. For critical incidents the reason differs: 163 of 205 breached because real alerts were still arriving at the deadline. Critical SLAs may need a containment target instead of a resolution target. Severity rises with alert count in this model, which strengthens the pattern.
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

-- @Q23 Pick-up speed by day and shift
-- @data Modelled queue, real arrivals
-- @uses Pivot with FILTER, percentile_cont, date bucketing
-- @question When does the queue overwhelm the staff on duty?
-- @logic Median minutes to acknowledge, pivoted so each day is a row and each shift a column. The shift is the one the incident arrived in.
-- @finding On 4 June, 2,586 incidents reached analysts and only 46.4% were picked up in time. On 13 June, 2,249 arrived and 98.3% were. In this model, capacity breaks at roughly 2,300 to 2,500 analyst incidents a day.
SELECT detected_on, to_char(detected_on, 'Dy') AS weekday, count(*) AS analyst_incidents,
       round((percentile_cont(0.5) WITHIN GROUP (ORDER BY ack_minutes) FILTER (WHERE h < 8))::numeric) AS night_median_min,
       round((percentile_cont(0.5) WITHIN GROUP (ORDER BY ack_minutes) FILTER (WHERE h BETWEEN 8 AND 15))::numeric) AS day_median_min,
       round((percentile_cont(0.5) WITHIN GROUP (ORDER BY ack_minutes) FILTER (WHERE h >= 16))::numeric) AS evening_median_min,
       round(100.0 * count(*) FILTER (WHERE ack_minutes <= ack_target_minutes) / count(ack_minutes), 1) AS picked_up_in_target_pct
FROM (SELECT *, EXTRACT(hour FROM detected_at)::int AS h FROM rpt.v_incident WHERE handling_mode = 'Analyst') x
GROUP BY 1 ORDER BY 1;

-- @Q24 Fair comparison of analysts
-- @data Modelled
-- @uses Peer benchmark join, RANK within partition, HAVING, ratio of actual to expected
-- @question Who is faster or slower than colleagues with the same kind of work?
-- @logic Raw averages punish people who take hard cases. Each incident is compared with the median for the same severity and grade, and the ratios are averaged on a log scale. 1.00 means as expected, 1.20 means 20% slower.
-- @finding Simulated result. After adjusting for severity and grade, the slowest L1 analyst takes about twice as long as the fastest (1.45 against 0.70). A real SOC should use this to start a conversation, not to score people.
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

-- @Q25 Workload rolled up the reporting line
-- @data Modelled
-- @uses Recursive CTE (hierarchy), path column, LEFT JOIN
-- @question Is work shared evenly between teams?
-- @logic The recursive CTE starts at each lead and walks down, so a lead's total includes everyone below them, however many levels there are. The open count per person shows real pressure better than the team total.
-- @finding Simulated result. Incidents per person range from 147 to 175. Sara Roach's team has the most open incidents (196) with a below-average load, so its open work deserves a look.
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

-- @Q26 Work list for the next shift
-- @data Modelled
-- @uses ROW_NUMBER with a business ORDER BY, interval arithmetic
-- @question Which open incidents should be worked first?
-- @logic Open incidents that can still meet their deadline come first, ordered by time left, because effort there still changes the result. Critical and High only.
-- @finding The first case has 1.9 hours left. Six of the next nine are lateral movement at the same client (Client 0014) and should be checked together, as they may be related. No critical incident could still meet its deadline.
SELECT ROW_NUMBER() OVER (ORDER BY severity_rank, resolve_due_at) AS work_order, incident_id, severity, service_tier, category_name, current_status,
       round((EXTRACT(epoch FROM resolve_due_at - snapshot_at) / 3600)::numeric, 1) AS hours_left
FROM rpt.v_incident WHERE is_open AND resolve_due_at > snapshot_at AND severity_rank <= 2
ORDER BY work_order LIMIT 10;

-- @Q27 Cost of reopened incidents
-- @data Modelled
-- @uses Semi-join (correlated EXISTS), filtered percentiles
-- @question How much does rework cost?
-- @logic EXISTS marks incidents that were ever reopened. Comparing medians within severity avoids mixing case types.
-- @finding Simulated result. About 2% of incidents are reopened, and they take two to three and a half times as long. Reopening is rare, so it matters less than long investigations.
SELECT severity,
       count(*) FILTER (WHERE reopened) AS reopened, round(100.0 * count(*) FILTER (WHERE reopened) / count(*), 1) AS reopened_pct,
       round((percentile_cont(0.5) WITHIN GROUP (ORDER BY resolve_hours) FILTER (WHERE NOT reopened))::numeric, 1) AS median_hours_once,
       round((percentile_cont(0.5) WITHIN GROUP (ORDER BY resolve_hours) FILTER (WHERE reopened))::numeric, 1) AS median_hours_reopened
FROM (SELECT v.*, EXISTS (SELECT 1 FROM core.incident_status_history h WHERE h.incident_id = v.incident_id AND h.to_status = 'Reopened') AS reopened
      FROM rpt.v_incident v WHERE handling_mode = 'Analyst' AND resolved_at IS NOT NULL) x
GROUP BY severity, severity_rank ORDER BY severity_rank;
