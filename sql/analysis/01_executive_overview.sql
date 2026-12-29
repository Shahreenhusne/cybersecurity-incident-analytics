-- SOC executive overview. Run after 06_reporting_view.sql.
SET TimeZone = 'UTC';

-- @Q01 Daily volume and growth
-- @data Real
-- @uses LAG, running total, window ORDER BY
-- @question Is incident volume growing, once the weekly pattern is removed?
-- @logic LAG(…, 7) compares each day with the same weekday a week earlier. Comparing with the day before would mostly show the weekend dip.
-- @finding No steady growth. Week 2 was lower on Monday and Tuesday, higher on Wednesday (+13.9%) and Thursday (+20.6%), then lower again. The last weekend fell sharply. GUIDE does not say how incidents were collected, so the late fall may not mean fewer attacks.
SELECT detected_on, to_char(detected_on, 'Dy') AS weekday, incidents,
       LAG(incidents, 7) OVER w AS same_day_last_week,
       round(100.0 * (incidents - LAG(incidents, 7) OVER w) / LAG(incidents, 7) OVER w, 1) AS growth_pct,
       SUM(incidents) OVER w AS running_total
FROM (SELECT detected_on, count(*) AS incidents FROM rpt.v_incident GROUP BY detected_on) d
WINDOW w AS (ORDER BY detected_on)
ORDER BY detected_on;

-- @Q02 Demand by shift, weekday against weekend
-- @data Real
-- @uses Conditional aggregation (FILTER), CASE bands
-- @question When do incidents arrive, and how different are weekends?
-- @logic Counts are divided by the number of weekdays (10) and weekend days (4), because the raw totals are not comparable.
-- @finding Weekday evenings (UTC) bring 1,516 incidents a day, twice the night level. Weekends are much quieter, but a larger share of their incidents is confirmed: 24 to 30% against 16 to 20% on weekdays. Weekend cover should not be cut in line with volume.
SELECT CASE WHEN h < 8 THEN '1 Night 00-08' WHEN h < 16 THEN '2 Day 08-16' ELSE '3 Evening 16-24' END AS shift_utc,
       round(count(*) FILTER (WHERE dow < 6) / 10.0) AS per_weekday,
       round(count(*) FILTER (WHERE dow >= 6) / 4.0) AS per_weekend_day,
       round(100.0 * count(*) FILTER (WHERE is_confirmed AND dow < 6)  / count(triage_grade) FILTER (WHERE dow < 6), 1)  AS weekday_confirmed_pct,
       round(100.0 * count(*) FILTER (WHERE is_confirmed AND dow >= 6) / count(triage_grade) FILTER (WHERE dow >= 6), 1) AS weekend_confirmed_pct
FROM (SELECT *, EXTRACT(hour FROM detected_at) AS h, EXTRACT(isodow FROM detected_at) AS dow FROM rpt.v_incident) x
GROUP BY 1 ORDER BY 1;

-- @Q03 Sudden bursts at a single client
-- @data Real
-- @uses generate_series, CROSS JOIN grid, rolling average (ROWS BETWEEN), chained CTEs
-- @question Which clients had an hour far above their own normal level?
-- @logic A grid of every client and every hour is built first, so quiet hours count as zero. Each hour is compared with that client's average over the previous 24 hours, excluding itself. Bursts of fewer than 25 incidents are ignored.
-- @finding All seven bursts come from three clients, and almost none of the incidents were confirmed. Sudden volume is a better sign of a noisy tool than of an attack.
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

-- @Q04 Client concentration (Pareto)
-- @data Real
-- @uses RANK, LAG, running total, share of total, chained CTEs
-- @question How many clients produce most of the confirmed incidents?
-- @logic Clients are ranked by confirmed incidents and a running share is built. The output shows how many clients are needed to reach each level.
-- @finding Seven of 63 clients (11%) produce half of all confirmed incidents, and 16 produce 80%. Security reviews should start with those clients.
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

-- @Q05 Weekly KPI scorecard
-- @data Real and modelled
-- @uses Conditional aggregation, ordered-set aggregate, columns to rows with LATERAL VALUES
-- @question How did the headline KPIs move between the two weeks?
-- @logic Each KPI is calculated once per week and then turned from columns into rows. The resolution KPI uses only incidents detected at least 72 hours before their week ended. Otherwise week 2 would include incidents that have not had 72 hours yet.
-- @finding Quality barely moved: the confirmed and false positive rates changed by 1.2 points or less. In the simulation, pick-up time halved because the queue of 4 and 5 June did not return.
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

-- @Q06 SLA compliance by contract tier and severity
-- @data Modelled
-- @uses GROUPING SETS, GROUPING(), three-state logic
-- @question Which contracts are most at risk?
-- @logic sla_met is TRUE, FALSE or NULL. NULL means open and still in time, and is left out of both sides. GROUPING SETS adds the subtotals in one pass. Playbook incidents are excluded because they close in minutes.
-- @finding Simulated result. Critical incidents meet their SLA only 52.9% of the time, and for Gold clients just 5.5%. Gold compliance is lowest overall because its targets are the tightest. Query 22 shows why critical cases breach.
SELECT CASE WHEN GROUPING(service_tier) = 1 THEN 'All tiers' ELSE service_tier END AS tier,
       CASE WHEN GROUPING(severity) = 1 THEN 'All severities' ELSE severity END AS severity,
       count(sla_met) AS judged, count(*) FILTER (WHERE NOT sla_met) AS breached,
       round(100.0 * count(*) FILTER (WHERE sla_met) / count(sla_met), 1) AS compliance_pct
FROM rpt.v_incident WHERE handling_mode = 'Analyst'
GROUP BY GROUPING SETS ((service_tier, severity), (service_tier), (severity), ())
ORDER BY GROUPING(service_tier), CASE service_tier WHEN 'Gold' THEN 1 WHEN 'Silver' THEN 2 ELSE 3 END,
         GROUPING(severity), min(severity_rank);

-- @Q07 What each client is mainly attacked with
-- @data Real
-- @uses ROW_NUMBER, top-1 per group, aggregate of an aggregate
-- @question Do clients share one main threat, or does each need its own plan?
-- @logic ROW_NUMBER picks the most frequent confirmed category per client. The outer query counts how many clients share each main threat.
-- @finding Initial access is the main confirmed threat for 26 of 63 clients, and makes up 81% of their confirmed incidents on average. One shared phishing and access defence would help the most clients. Eight clients had no confirmed incident.
WITH per_client AS (
    SELECT organization_id, category_name, count(*) AS n, SUM(count(*)) OVER (PARTITION BY organization_id) AS client_total,
           ROW_NUMBER() OVER (PARTITION BY organization_id ORDER BY count(*) DESC, category_name) AS rn
    FROM rpt.v_incident WHERE is_confirmed GROUP BY 1, 2
)
SELECT category_name AS main_threat, count(*) AS clients, round(avg(100.0 * n / client_total)) AS avg_share_of_client_pct
FROM per_client WHERE rn = 1 GROUP BY 1 ORDER BY clients DESC, 1;
