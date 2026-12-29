-- =====================================================================
-- 08_star_schema.sql : star schema for Power BI (schema rpt).
-- Dimensions filter facts in one direction. Facts below an incident
-- (detectors, techniques, indicators, status time, timeline) are filtered
-- through the incident. Unknown members get their own row, so nothing
-- disappears from a total because a key is missing.
-- =====================================================================
SET client_min_messages = warning;
SET TimeZone = 'UTC';

DROP VIEW IF EXISTS rpt.dim_date, rpt.dim_hour, rpt.dim_client, rpt.dim_asset, rpt.dim_threat_category, rpt.dim_severity, rpt.dim_analyst,
    rpt.fact_incident, rpt.fact_incident_detector, rpt.fact_incident_technique, rpt.fact_incident_indicator, rpt.fact_status_time, rpt.fact_timeline, rpt.fact_vulnerability CASCADE;

DROP MATERIALIZED VIEW IF EXISTS rpt.mv_incident;

-- ---------- Dimensions ------------------------------------------------
CREATE VIEW rpt.dim_date AS
SELECT d::date AS date, to_char(d, 'Dy DD Mon') AS day_label, to_char(d, 'Dy') AS weekday, EXTRACT(isodow FROM d)::int AS weekday_no,
       CASE WHEN d::date < '2024-06-10' THEN 1 ELSE 2 END AS week_no,
       CASE WHEN d::date < '2024-06-10' THEN 'Week 1 (3-9 Jun)' ELSE 'Week 2 (10-16 Jun)' END AS week_label,
       CASE WHEN EXTRACT(isodow FROM d) >= 6 THEN 'Weekend' ELSE 'Weekday' END AS day_type
FROM generate_series(date '2024-06-03', date '2024-06-16', interval '1 day') d;

CREATE VIEW rpt.dim_hour AS
SELECT h AS hour, lpad(h::text, 2, '0') || ':00' AS hour_label,
       CASE WHEN h < 8 THEN 'Night 00-08' WHEN h < 16 THEN 'Day 08-16' ELSE 'Evening 16-24' END AS shift, h / 8 + 1 AS shift_no
FROM generate_series(0, 23) h;

CREATE VIEW rpt.dim_client AS
SELECT organization_id AS client_key, organization_name AS client_name, service_tier,
       CASE service_tier WHEN 'Gold' THEN 1 WHEN 'Silver' THEN 2 ELSE 3 END AS tier_no
FROM core.organizations;

CREATE VIEW rpt.dim_asset AS
SELECT a.asset_id AS asset_key, 'Asset ' || lpad(a.asset_id::text, 5, '0') AS asset_name, o.organization_name AS asset_client,
       a.asset_type, a.platform, d.department_name AS department,
       a.criticality AS criticality_no, (ARRAY['1 Business critical','2 High','3 Medium','4 Low'])[a.criticality] AS criticality,
       CASE WHEN a.is_internet_facing THEN 'Internet facing' ELSE 'Internal' END AS exposure
FROM core.assets a JOIN core.organizations o USING (organization_id) JOIN core.departments d USING (department_id)
UNION ALL SELECT -1, 'No device recorded', 'Unknown', 'Unknown', 'Unknown', 'Unknown', 5, 'Unknown', 'Unknown';

CREATE VIEW rpt.dim_threat_category AS
SELECT category_id AS category_key,
       initcap(left(regexp_replace(category_name, '([a-z])([A-Z])', '\1 \2', 'g'), 1)) || lower(substr(regexp_replace(category_name, '([a-z])([A-Z])', '\1 \2', 'g'), 2)) AS category,
       category_group
FROM core.threat_categories;

CREATE VIEW rpt.dim_severity AS
SELECT * FROM (VALUES (1, 'Critical'), (2, 'High'), (3, 'Medium'), (4, 'Low')) s(severity_key, severity);

CREATE VIEW rpt.dim_analyst AS
SELECT a.analyst_id::int AS analyst_key, a.full_name AS analyst, a.employee_code, a.role_tier, a.shift AS analyst_shift, coalesce(m.full_name, 'None') AS team_lead
FROM core.security_analysts a LEFT JOIN core.security_analysts m ON m.analyst_id = a.manager_id
UNION ALL SELECT -1, 'Closed by playbook', 'AUTO', 'Playbook', 'Playbook', 'Playbook'
UNION ALL SELECT -2, 'Not yet assigned', 'NONE', 'Waiting', 'Waiting', 'Waiting';

-- ---------- Facts -----------------------------------------------------
-- Materialized: the recurrence, noise and breach-cause columns take work to
-- calculate, and every Power BI refresh would otherwise repeat it.
CREATE MATERIALIZED VIEW rpt.mv_incident AS
WITH confirmed AS (
    SELECT incident_id, asset_id, category_id, detected_at FROM rpt.v_incident WHERE is_confirmed AND asset_id IS NOT NULL
), repeats AS (                                          -- same rule as Q28
    SELECT w.incident_id FROM confirmed w WHERE EXISTS (
        SELECT 1 FROM confirmed p WHERE p.asset_id = w.asset_id AND p.category_id = w.category_id
          AND p.detected_at BETWEEN w.detected_at - interval '7 days' AND w.detected_at - interval '1 day'
          AND NOT EXISTS (SELECT 1 FROM core.incident_alerts a JOIN core.incident_alerts b USING (source_alert_id)
                          WHERE a.incident_id = w.incident_id AND b.incident_id = p.incident_id))
), noise_rule AS MATERIALIZED (                          -- same rule as Q38, learned from week 1 only
    SELECT organization_id, detector_id FROM (
        SELECT DISTINCT v.organization_id, a.detector_id, v.incident_id, v.is_confirmed, v.triage_grade
        FROM core.incident_alerts a JOIN rpt.v_incident v USING (incident_id) WHERE v.week_no = 1) x
    GROUP BY 1, 2 HAVING count(triage_grade) >= 20 AND count(*) FILTER (WHERE is_confirmed) = 0
), per_incident AS (
    SELECT a.incident_id, count(*) AS alert_count, bool_and(r.detector_id IS NOT NULL) AS all_noise
    FROM core.incident_alerts a JOIN core.security_incidents i USING (incident_id)
    LEFT JOIN noise_rule r ON r.organization_id = i.organization_id AND r.detector_id = a.detector_id GROUP BY 1
), pending AS (
    SELECT incident_id, sum(ended - changed_at) AS pending_time FROM (
        SELECT h.incident_id, h.to_status, h.changed_at, coalesce(LEAD(h.changed_at) OVER (PARTITION BY h.incident_id ORDER BY h.sequence_no), p.snapshot_at) AS ended
        FROM core.incident_status_history h CROSS JOIN stg.period p) x WHERE to_status = 'Pending' GROUP BY 1
)
SELECT v.incident_id AS incident_key, 'INC-' || lpad(v.incident_id::text, 6, '0') AS incident,
       v.organization_id AS client_key, coalesce(v.asset_id, -1) AS asset_key, v.category_id AS category_key, v.severity_rank AS severity_key,
       CASE WHEN v.handling_mode = 'Automated' THEN -1 ELSE coalesce(v.assigned_analyst_id, -2) END::int AS analyst_key,
       v.detected_on AS detected_date, (v.resolved_at AT TIME ZONE 'UTC')::date AS resolved_date, EXTRACT(hour FROM v.detected_at)::int AS detected_hour,
       (v.detected_at AT TIME ZONE 'UTC') AS detected_time, (v.resolved_at AT TIME ZONE 'UTC') AS resolved_time, (v.resolve_due_at AT TIME ZONE 'UTC') AS due_time,
       coalesce(v.triage_grade, 'Not graded') AS triage_grade, v.handling_mode, v.current_status,
       pi.alert_count::int AS alert_count,
       round(v.detect_hours, 3)::float8 AS detect_hours, round(v.ack_minutes, 2)::float8 AS ack_minutes, round(v.resolve_hours, 3)::float8 AS resolve_hours,
       CASE WHEN v.sla_met THEN 'Met' WHEN NOT v.sla_met THEN 'Breached' ELSE 'In time, still open' END AS sla_outcome,
       CASE WHEN v.ack_minutes IS NULL THEN 'None' WHEN v.ack_minutes <= v.ack_target_minutes THEN 'In target' ELSE 'Late' END AS pickup_outcome,
       CASE WHEN v.sla_met IS DISTINCT FROM FALSE THEN 'Not breached'                                    -- same order as Q22
            WHEN v.last_alert_at > v.resolve_due_at THEN 'Attack still active'
            WHEN coalesce(v.ack_minutes, 1e9) > v.ack_target_minutes AND v.handling_mode = 'Analyst' THEN 'Picked up late'
            WHEN coalesce(v.resolved_at, v.snapshot_at) - coalesce(pd.pending_time, interval '0') <= v.resolve_due_at THEN 'Waiting on client'
            ELSE 'Long investigation' END AS breach_cause,
       CASE WHEN v.week_no = 2 AND v.is_confirmed AND v.asset_id IS NOT NULL THEN CASE WHEN r.incident_id IS NOT NULL THEN 'Repeat' ELSE 'First time' END ELSE 'Not tested' END AS recurrence,
       CASE WHEN v.week_no = 1 THEN 'Used to learn the rule' WHEN pi.all_noise THEN 'Would be closed' ELSE 'Would be kept' END AS noise_rule
FROM rpt.v_incident v
JOIN per_incident pi USING (incident_id)
LEFT JOIN repeats r USING (incident_id)
LEFT JOIN pending pd USING (incident_id);
CREATE UNIQUE INDEX ON rpt.mv_incident (incident_key);
-- Power BI's PostgreSQL connector lists views but not materialized views.
CREATE VIEW rpt.fact_incident AS SELECT * FROM rpt.mv_incident;

CREATE VIEW rpt.fact_incident_detector AS
SELECT DISTINCT incident_id AS incident_key, detector_id, 'Detector ' || detector_id AS detector FROM core.incident_alerts;

CREATE VIEW rpt.fact_incident_technique AS               -- sub-techniques rolled up to the parent, as in Q11
SELECT DISTINCT a.incident_id AS incident_key, p.technique_id, p.technique_name AS technique, initcap(replace(p.primary_tactic, '-', ' ')) AS tactic
FROM core.alert_techniques at JOIN core.incident_alerts a USING (incident_alert_id)
JOIN core.attack_techniques t USING (technique_id) JOIN core.attack_techniques p ON p.technique_id = coalesce(t.parent_technique_id, t.technique_id);

CREATE VIEW rpt.fact_incident_indicator AS               -- only indicators seen at two or more clients
WITH pairs AS (
    SELECT DISTINCT a.incident_id, e.intel_id, i.organization_id FROM core.alert_evidence e
    JOIN core.incident_alerts a USING (incident_alert_id) JOIN core.security_incidents i USING (incident_id) WHERE e.intel_id IS NOT NULL
), shared AS (SELECT intel_id FROM pairs GROUP BY 1 HAVING count(DISTINCT organization_id) > 1)
SELECT p.incident_id AS incident_key, p.organization_id AS indicator_client_key, ti.indicator_type, ti.indicator_type || ' ' || lpad(p.intel_id::text, 5, '0') AS indicator
FROM pairs p JOIN shared USING (intel_id) JOIN core.threat_intelligence ti USING (intel_id);

CREATE VIEW rpt.fact_status_time AS
SELECT h.incident_id AS incident_key, h.to_status AS status,
       CASE h.to_status WHEN 'New' THEN 1 WHEN 'Acknowledged' THEN 2 WHEN 'Investigating' THEN 3 WHEN 'Pending' THEN 4 WHEN 'Contained' THEN 5 ELSE 6 END AS status_no,
       round(EXTRACT(epoch FROM coalesce(LEAD(h.changed_at) OVER (PARTITION BY h.incident_id ORDER BY h.sequence_no), p.snapshot_at) - h.changed_at) / 3600, 3)::float8 AS hours_in_status
FROM core.incident_status_history h CROSS JOIN stg.period p;

CREATE VIEW rpt.fact_timeline AS
SELECT incident_id AS incident_key, (alert_at AT TIME ZONE 'UTC') AS event_time, 'Alert (real)' AS source, c.category || ' - detector ' || detector_id AS detail
FROM core.incident_alerts a JOIN rpt.dim_threat_category c ON c.category_key = a.category_id
UNION ALL
SELECT incident_id, (event_at AT TIME ZONE 'UTC'), 'Step (simulated)', concat_ws(' ', event_type, NULLIF('to ' || new_value, 'to ')) FROM core.incident_events
UNION ALL
SELECT incident_id, (changed_at AT TIME ZONE 'UTC'), 'Status (simulated)', to_status FROM core.incident_status_history;

CREATE VIEW rpt.fact_vulnerability AS
SELECT av.asset_id AS asset_key, a.organization_id AS client_key, av.cve_id, v.vendor, v.product, v.vulnerability_name,
       CASE WHEN v.used_in_ransomware THEN 'Yes' ELSE 'No' END AS ransomware_linked, av.found_on, av.remediated_on,
       CASE WHEN av.remediated_on IS NULL THEN 'Open' ELSE 'Fixed' END AS finding_status,
       coalesce(av.remediated_on, p.snapshot_at::date) - av.found_on AS days_open
FROM core.asset_vulnerabilities av JOIN core.assets a USING (asset_id) JOIN core.vulnerabilities v USING (cve_id) CROSS JOIN stg.period p;
