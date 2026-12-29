-- =====================================================================
-- 05_validate_load.sql : checks the finished load. Any failure stops the
-- script with an error, so a green run means every check passed.
-- =====================================================================
SET TimeZone = 'UTC';
SET search_path = core;

CREATE TEMP TABLE checks (check_name text, bad_rows bigint);
INSERT INTO checks
SELECT 'Incidents in core = incidents cleaned', abs((SELECT count(*) FROM security_incidents) - (SELECT count(*) FROM stg.incidents))
UNION ALL SELECT 'Alerts in core = alerts cleaned', abs((SELECT count(*) FROM incident_alerts) - (SELECT count(*) FROM stg.alerts))
UNION ALL SELECT 'Evidence in core = evidence cleaned', abs((SELECT count(*) FROM alert_evidence) - (SELECT count(*) FROM stg.evidence))
UNION ALL SELECT 'Assets in core = devices found', abs((SELECT count(*) FROM assets) - (SELECT count(*) FROM stg.assets))
UNION ALL SELECT 'Status history fully loaded', abs((SELECT count(*) FROM incident_status_history) - (SELECT count(*) FROM raw.model_status_history))
UNION ALL SELECT 'Events fully loaded', abs((SELECT count(*) FROM incident_events) - (SELECT count(*) FROM raw.model_events))
UNION ALL SELECT 'Incident first and last alert match its alerts', count(*) FROM (
    SELECT i.incident_id FROM security_incidents i JOIN incident_alerts a USING (incident_id)
    GROUP BY i.incident_id HAVING min(a.alert_at) <> i.detected_at OR max(a.alert_at) <> i.last_alert_at) x
UNION ALL SELECT 'Current status = last status in history', count(*) FROM security_incidents i
    JOIN (SELECT DISTINCT ON (incident_id) incident_id, to_status FROM incident_status_history ORDER BY incident_id, sequence_no DESC) h USING (incident_id)
    WHERE h.to_status <> i.current_status
UNION ALL SELECT 'Status history is a continuous chain in time order', count(*) FROM (
    SELECT from_status, changed_at, sequence_no,
           LAG(to_status) OVER w AS prev_status, LAG(changed_at) OVER w AS prev_at, LAG(sequence_no) OVER w AS prev_no
    FROM incident_status_history WINDOW w AS (PARTITION BY incident_id ORDER BY sequence_no)) x
    WHERE prev_no IS NOT NULL AND (from_status <> prev_status OR changed_at < prev_at OR sequence_no <> prev_no + 1)
UNION ALL SELECT 'SLA policy matches the client contract', count(*) FROM security_incidents i
    JOIN organizations o USING (organization_id) JOIN sla_policies s USING (sla_policy_id) WHERE s.service_tier <> o.service_tier
UNION ALL SELECT 'Analyst incidents have an analyst once acknowledged', count(*) FROM security_incidents
    WHERE acknowledged_at IS NOT NULL AND assigned_analyst_id IS NULL
UNION ALL SELECT 'Nothing is dated after the snapshot', (SELECT count(*) FROM security_incidents, stg.period
    WHERE GREATEST(last_alert_at, acknowledged_at, contained_at, resolved_at, closed_at) >= snapshot_at)
    + (SELECT count(*) FROM incident_status_history, stg.period WHERE changed_at >= snapshot_at)
    + (SELECT count(*) FROM incident_events, stg.period WHERE event_at >= snapshot_at)
UNION ALL SELECT 'No vulnerability found before CISA listed it', count(*) FROM asset_vulnerabilities JOIN vulnerabilities USING (cve_id) WHERE found_on < kev_added_on
UNION ALL SELECT 'Evidence device belongs to the incident client', count(*) FROM alert_evidence e JOIN incident_alerts a USING (incident_alert_id)
    JOIN security_incidents i USING (incident_id) JOIN assets s ON s.asset_id = e.asset_id WHERE s.organization_id <> i.organization_id
UNION ALL SELECT 'No filler device survived as an asset', count(*) FROM assets WHERE source_device_name = 153085
UNION ALL SELECT 'Every planted error was found, and nothing else', count(*) FROM (
    SELECT source_org_id, source_incident_id, issue FROM stg.workflow WHERE issue IS NOT NULL) f
    FULL JOIN raw.model_planted_errors p USING (source_org_id, source_incident_id) WHERE f.issue IS DISTINCT FROM p.error_type;

SELECT check_name, bad_rows, CASE WHEN bad_rows = 0 THEN 'PASS' ELSE 'FAIL' END AS result FROM checks;
DO $$ BEGIN IF EXISTS (SELECT 1 FROM checks WHERE bad_rows > 0) THEN RAISE EXCEPTION 'Validation failed'; END IF; END $$;

SELECT 'organizations' AS table_name, count(*) AS row_count FROM organizations
UNION ALL SELECT 'departments', count(*) FROM departments
UNION ALL SELECT 'assets', count(*) FROM assets
UNION ALL SELECT 'threat_categories', count(*) FROM threat_categories
UNION ALL SELECT 'attack_techniques', count(*) FROM attack_techniques
UNION ALL SELECT 'security_analysts', count(*) FROM security_analysts
UNION ALL SELECT 'sla_policies', count(*) FROM sla_policies
UNION ALL SELECT 'security_incidents', count(*) FROM security_incidents
UNION ALL SELECT 'incident_alerts', count(*) FROM incident_alerts
UNION ALL SELECT 'alert_techniques', count(*) FROM alert_techniques
UNION ALL SELECT 'alert_evidence', count(*) FROM alert_evidence
UNION ALL SELECT 'threat_intelligence', count(*) FROM threat_intelligence
UNION ALL SELECT 'incident_events', count(*) FROM incident_events
UNION ALL SELECT 'incident_status_history', count(*) FROM incident_status_history
UNION ALL SELECT 'vulnerabilities', count(*) FROM vulnerabilities
UNION ALL SELECT 'asset_vulnerabilities', count(*) FROM asset_vulnerabilities;
