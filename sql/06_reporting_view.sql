-- =====================================================================
-- 06_reporting_view.sql : one row per incident with the KPI rules applied.
-- Every analysis query and Power BI read these rules from here, so a KPI
-- cannot have two definitions.
-- =====================================================================
SET client_min_messages = warning;
CREATE SCHEMA IF NOT EXISTS rpt;
DROP VIEW IF EXISTS rpt.v_incident CASCADE;
CREATE VIEW rpt.v_incident AS
SELECT i.incident_id, i.organization_id, o.organization_name, o.service_tier,
       i.category_id, c.category_name, c.category_group,
       i.asset_id, i.assigned_analyst_id,
       i.severity,
       CASE i.severity WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END AS severity_rank,
       i.triage_grade,
       (i.triage_grade = 'True Positive')  AS is_confirmed,        -- NULL when not graded
       (i.triage_grade = 'False Positive') AS is_false_positive,
       i.handling_mode, i.current_status,
       i.occurred_at, i.detected_at, i.last_alert_at, i.acknowledged_at, i.contained_at, i.resolved_at, i.closed_at,
       (i.detected_at AT TIME ZONE 'UTC')::date AS detected_on,
       CASE WHEN i.detected_at < p.window_start + interval '7 days' THEN 1 ELSE 2 END AS week_no,
       EXTRACT(epoch FROM i.detected_at     - i.occurred_at) / 3600 AS detect_hours,
       EXTRACT(epoch FROM i.acknowledged_at - i.detected_at) / 60   AS ack_minutes,
       EXTRACT(epoch FROM i.resolved_at     - i.detected_at) / 3600 AS resolve_hours,
       s.ack_minutes     AS ack_target_minutes,
       s.resolve_minutes AS resolve_target_minutes,
       i.detected_at + s.resolve_minutes * interval '1 minute' AS resolve_due_at,
       (i.resolved_at IS NULL) AS is_open,
       -- TRUE met, FALSE breached, NULL still open and still in time
       CASE WHEN i.resolved_at IS NOT NULL THEN i.resolved_at <= i.detected_at + s.resolve_minutes * interval '1 minute'
            WHEN p.snapshot_at > i.detected_at + s.resolve_minutes * interval '1 minute' THEN FALSE END AS sla_met,
       p.window_start, p.snapshot_at
FROM core.security_incidents i
JOIN core.organizations o     USING (organization_id)
JOIN core.threat_categories c USING (category_id)
JOIN core.sla_policies s      USING (sla_policy_id)
CROSS JOIN stg.period p;
