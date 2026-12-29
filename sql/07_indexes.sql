-- =====================================================================
-- 07_indexes.sql : performance indexes, each kept because a test showed
-- it helps (see docs/04_sql_analysis.md). Primary and unique keys already
-- have indexes, so those columns are not repeated here.
-- =====================================================================
SET client_min_messages = warning;
CREATE INDEX IF NOT EXISTS ix_evidence_alert       ON core.alert_evidence (incident_alert_id);
CREATE INDEX IF NOT EXISTS ix_evidence_intel       ON core.alert_evidence (intel_id) WHERE intel_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_events_incident      ON core.incident_events (incident_id, event_at);
CREATE INDEX IF NOT EXISTS ix_alerts_detector      ON core.incident_alerts (detector_id);
CREATE INDEX IF NOT EXISTS ix_incidents_org_time   ON core.security_incidents (organization_id, detected_at);
CREATE INDEX IF NOT EXISTS ix_incidents_open       ON core.security_incidents (severity, detected_at) WHERE resolved_at IS NULL;
CREATE INDEX IF NOT EXISTS ix_incidents_recurrence ON core.security_incidents (asset_id, category_id, detected_at)
    WHERE triage_grade = 'True Positive' AND asset_id IS NOT NULL;
-- VACUUM marks pages as fully visible, which lets PostgreSQL answer some queries
-- from the index alone. Freshly loaded tables have not had this yet.
VACUUM (ANALYZE) core.security_incidents, core.incident_alerts, core.alert_evidence, core.incident_events;
