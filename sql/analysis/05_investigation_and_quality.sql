-- Incident investigation and data quality.
SET TimeZone = 'UTC';

-- @Q35 Full timeline of one incident
-- @data Real alerts, modelled workflow
-- @uses UNION ALL of three sources, window MIN, subquery to pick the case
-- @question What happened in this incident, in order?
-- @logic Alerts, handling steps and status changes are stacked into one list and sorted by time. This query feeds the drill-through page. The example is the critical confirmed incident with between 10 and 14 alerts and the most alert categories.
-- @finding The alerts are real and the response steps are simulated. New alerts kept arriving after containment, moving through execution, defence evasion and persistence. This is the view the drill-through page will show.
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

-- @Q36 How much do shared alerts inflate the totals?
-- @data Real
-- @uses COUNT(*) against COUNT(DISTINCT), window over an aggregate, HAVING
-- @question Which clients' alert counts are overstated?
-- @logic The same alert can sit in several incidents. Counting rows counts it several times. The difference from the distinct count is the error a simple report would make.
-- @finding For Client 0007, counting alert rows gives 2,253 when there are only 954 real alerts, an overstatement of 136%. Any alert total must use distinct IDs.
SELECT organization_name, count(*) AS alert_rows, count(DISTINCT a.source_alert_id) AS real_alerts,
       round(100.0 * (count(*) - count(DISTINCT a.source_alert_id)) / count(DISTINCT a.source_alert_id), 1) AS overstated_pct,
       RANK() OVER (ORDER BY 1.0 * count(*) / count(DISTINCT a.source_alert_id) DESC) AS rnk
FROM core.incident_alerts a JOIN rpt.v_incident v USING (incident_id)
GROUP BY 1 HAVING count(DISTINCT a.source_alert_id) >= 200 ORDER BY rnk LIMIT 8;

-- @Q37 Would muting noisy devices have been safe?
-- @data Real
-- @uses Out-of-sample test, chained CTEs, LEFT JOIN, conditional aggregation
-- @question If we had muted devices that produced only noise in week 1, what would we have missed in week 2?
-- @logic The rule is learned from week 1 only: at least 10 graded incidents and none confirmed. It is then judged on week 2, which it has not seen. Testing on the same data that built the rule would always look perfect.
-- @finding Muting 68 devices would have cut week 2 by 1,568 incidents (7.9%) and missed one confirmed incident out of 3,520. This is a small, very safe first step.
WITH rule AS (
    SELECT asset_id FROM rpt.v_incident WHERE week_no = 1 AND asset_id IS NOT NULL
    GROUP BY 1 HAVING count(triage_grade) >= 10 AND count(*) FILTER (WHERE is_confirmed) = 0
)
SELECT (SELECT count(*) FROM rule) AS devices_muted, count(*) AS week_2_incidents,
       count(r.asset_id) AS would_be_muted, round(100.0 * count(r.asset_id) / count(*), 1) AS workload_cut_pct,
       count(*) FILTER (WHERE r.asset_id IS NOT NULL AND v.is_confirmed) AS confirmed_missed,
       count(*) FILTER (WHERE v.is_confirmed) AS confirmed_in_week_2
FROM rpt.v_incident v LEFT JOIN rule r USING (asset_id) WHERE v.week_no = 2;

-- @Q38 Would tuning detectors per client have been safe?
-- @data Real
-- @uses Out-of-sample test, NOT EXISTS, relational division, composite key join
-- @question Can we tune by detector and client pair instead of by device?
-- @logic A pair is tuned if it had at least 20 graded incidents in week 1 and none was confirmed. A week 2 incident is removed only if every detector in it was tuned for that client, which the double NOT EXISTS checks. One untuned detector is enough to keep the incident.
-- @finding The strongest finding. Tuning 152 detector and client pairs would have removed 53.7% of week 2 incidents and missed 35 of 3,520 confirmed ones (1.0%). Two of the 35 were high severity in our model. These incidents should be closed automatically with regular sampling, not deleted. Two weeks is also a short test.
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
