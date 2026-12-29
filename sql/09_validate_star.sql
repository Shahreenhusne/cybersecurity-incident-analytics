-- =====================================================================
-- 09_validate_star.sql : proves the star schema gives the same answers as
-- the core tables and has no orphan keys. Stops with an error if not.
-- =====================================================================
SET client_min_messages = warning;
CREATE TEMP TABLE star_checks (check_name text, bad_rows bigint);
INSERT INTO star_checks
SELECT 'One star row per incident', abs((SELECT count(*) FROM rpt.fact_incident) - (SELECT count(*) FROM core.security_incidents))
UNION ALL SELECT 'SLA outcome equals the reporting view', count(*) FROM rpt.fact_incident f JOIN rpt.v_incident v ON v.incident_id = f.incident_key
    WHERE (f.sla_outcome = 'Met') IS DISTINCT FROM coalesce(v.sla_met, false) OR (f.sla_outcome = 'Breached') IS DISTINCT FROM coalesce(NOT v.sla_met, false)
UNION ALL SELECT 'Every breach has a cause, and only breaches do', count(*) FROM rpt.fact_incident WHERE (sla_outcome = 'Breached') <> (breach_cause <> 'Not breached')
UNION ALL SELECT 'Repeats are all confirmed week 2 incidents', count(*) FROM rpt.fact_incident WHERE recurrence = 'Repeat' AND (triage_grade <> 'True Positive' OR detected_date < '2024-06-10')
UNION ALL SELECT 'No orphan keys in the incident table', count(*) FROM rpt.fact_incident f
    LEFT JOIN rpt.dim_client c USING (client_key) LEFT JOIN rpt.dim_asset a USING (asset_key) LEFT JOIN rpt.dim_threat_category t USING (category_key)
    LEFT JOIN rpt.dim_severity s USING (severity_key) LEFT JOIN rpt.dim_analyst n USING (analyst_key) LEFT JOIN rpt.dim_date d ON d.date = f.detected_date
    LEFT JOIN rpt.dim_hour h ON h.hour = f.detected_hour
    WHERE c.client_key IS NULL OR a.asset_key IS NULL OR t.category_key IS NULL OR s.severity_key IS NULL OR n.analyst_key IS NULL OR d.date IS NULL OR h.hour IS NULL
UNION ALL SELECT 'Dimension keys are unique', (SELECT count(*) - count(DISTINCT asset_key) FROM rpt.dim_asset) + (SELECT count(*) - count(DISTINCT analyst_key) FROM rpt.dim_analyst)
    + (SELECT count(*) - count(DISTINCT client_key) FROM rpt.dim_client) + (SELECT count(*) - count(DISTINCT category_key) FROM rpt.dim_threat_category)
UNION ALL SELECT 'Timeline holds every alert, step and status', abs((SELECT count(*) FROM rpt.fact_timeline) - (SELECT count(*) FROM core.incident_alerts) - (SELECT count(*) FROM core.incident_events) - (SELECT count(*) FROM core.incident_status_history))
UNION ALL SELECT 'No negative time in a status', count(*) FROM rpt.fact_status_time WHERE hours_in_status < 0;
SELECT check_name, bad_rows, CASE WHEN bad_rows = 0 THEN 'PASS' ELSE 'FAIL' END AS result FROM star_checks;
DO $$ BEGIN IF EXISTS (SELECT 1 FROM star_checks WHERE bad_rows > 0) THEN RAISE EXCEPTION 'Star schema validation failed'; END IF; END $$;
