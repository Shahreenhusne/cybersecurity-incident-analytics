-- =====================================================================
-- 04_load_core.sql : combines real facts (stg) with the modelled workflow
-- (raw.model_*), repairs workflow errors, and fills the core tables.
-- =====================================================================
SET client_min_messages = warning;
SET TimeZone = 'UTC';

CREATE TABLE raw.model_organizations (source_org_id text, organization_name text, service_tier text);
CREATE TABLE raw.model_sla (service_tier text, severity text, ack_minutes text, contain_minutes text, resolve_minutes text);
CREATE TABLE raw.model_analysts (employee_code text, full_name text, role_tier text, shift text, manager_code text);
CREATE TABLE raw.model_departments (department_name text, risk_tier text);
CREATE TABLE raw.model_assets (source_org_id text, device_name text, department_name text, asset_type text, platform text, criticality text, is_internet_facing text);
CREATE TABLE raw.model_asset_vulnerabilities (source_org_id text, device_name text, cve_id text, found_on text, remediated_on text);
CREATE TABLE raw.model_incidents (source_org_id text, source_incident_id text, severity text, handling_mode text, analyst_code text,
    current_status text, occurred_at text, acknowledged_at text, contained_at text, resolved_at text, closed_at text);
CREATE TABLE raw.model_status_history (source_org_id text, source_incident_id text, sequence_no text, from_status text, to_status text, changed_at text, changed_by text);
CREATE TABLE raw.model_events (source_org_id text, source_incident_id text, event_type text, event_at text, analyst_code text, old_value text, new_value text);
CREATE TABLE raw.model_planted_errors (source_org_id text, source_incident_id text, error_type text);
\copy raw.model_organizations FROM 'data/model/organizations.csv' WITH (FORMAT csv, HEADER)
\copy raw.model_sla FROM 'data/model/sla_policies.csv' WITH (FORMAT csv, HEADER)
\copy raw.model_analysts FROM 'data/model/analysts.csv' WITH (FORMAT csv, HEADER)
\copy raw.model_departments FROM 'data/model/departments.csv' WITH (FORMAT csv, HEADER)
\copy raw.model_assets FROM 'data/model/assets.csv' WITH (FORMAT csv, HEADER)
\copy raw.model_asset_vulnerabilities FROM 'data/model/asset_vulnerabilities.csv' WITH (FORMAT csv, HEADER)
\copy raw.model_incidents FROM 'data/model/incidents.csv' WITH (FORMAT csv, HEADER)
\copy raw.model_status_history FROM 'data/model/status_history.csv' WITH (FORMAT csv, HEADER)
\copy raw.model_events FROM 'data/model/events.csv' WITH (FORMAT csv, HEADER)
\copy raw.model_planted_errors FROM 'data/model/planted_errors.csv' WITH (FORMAT csv, HEADER)

BEGIN;
-- ---------- Reference tables -----------------------------------------
INSERT INTO core.organizations (source_org_id, organization_name, service_tier)
SELECT source_org_id::int, organization_name, service_tier FROM raw.model_organizations ORDER BY organization_name;

INSERT INTO core.departments (department_name, risk_tier)
SELECT department_name, risk_tier::smallint FROM raw.model_departments ORDER BY department_name;

INSERT INTO core.threat_categories (category_name, category_group)
SELECT c.category,
       CASE WHEN c.category IN ('InitialAccess','Exploit','WebExploit','Weaponization')                       THEN 'Initial entry'
            WHEN c.category IN ('CredentialAccess','CredentialStealing','PrivilegeEscalation','LateralMovement') THEN 'Identity and movement'
            WHEN c.category IN ('Malware','Ransomware','UnwantedSoftware','Execution','Persistence','DefenseEvasion') THEN 'Malware and execution'
            WHEN c.category IN ('CommandAndControl','Exfiltration','Collection','Impact')                      THEN 'Control and data loss'
            ELSE 'Suspicious activity' END
FROM (SELECT DISTINCT category FROM stg.alerts) c ORDER BY c.category;

INSERT INTO core.attack_techniques (technique_id, technique_name, parent_technique_id, primary_tactic, is_current)
SELECT technique_id, technique_name, NULLIF(parent_technique_id, ''), primary_tactic, is_current::boolean
FROM raw.attack_techniques;

INSERT INTO core.security_analysts (employee_code, full_name, role_tier, shift)
SELECT employee_code, full_name, role_tier, shift FROM raw.model_analysts ORDER BY employee_code;
UPDATE core.security_analysts a SET manager_id = m.analyst_id
FROM raw.model_analysts r JOIN core.security_analysts m ON m.employee_code = r.manager_code
WHERE r.employee_code = a.employee_code;

INSERT INTO core.sla_policies (service_tier, severity, ack_minutes, contain_minutes, resolve_minutes)
SELECT service_tier, severity, ack_minutes::int, contain_minutes::int, resolve_minutes::int FROM raw.model_sla;

INSERT INTO core.assets (organization_id, source_device_name, source_os_family, department_id, asset_type, platform, criticality, is_internet_facing)
SELECT o.organization_id, s.device_name, s.os_family, d.department_id, m.asset_type, m.platform, m.criticality::smallint, m.is_internet_facing::boolean
FROM stg.assets s
JOIN raw.model_assets m ON m.source_org_id::int = s.source_org_id AND m.device_name::bigint = s.device_name
JOIN core.organizations o ON o.source_org_id = s.source_org_id
JOIN core.departments d USING (department_name)
ORDER BY 1, 2;

INSERT INTO core.vulnerabilities (cve_id, vendor, product, vulnerability_name, kev_added_on, kev_due_on, used_in_ransomware)
SELECT cve_id, vendor, product, vulnerability_name, date_added::date, due_date::date, ransomware_use = 'Known'
FROM raw.kev CROSS JOIN stg.period p WHERE date_added::date < p.snapshot_at::date;     -- nothing from the future

INSERT INTO core.asset_vulnerabilities (asset_id, cve_id, found_on, remediated_on)
SELECT a.asset_id, v.cve_id, v.found_on::date, v.remediated_on::date
FROM raw.model_asset_vulnerabilities v
JOIN core.organizations o ON o.source_org_id = v.source_org_id::int
JOIN core.assets a ON a.organization_id = o.organization_id AND a.source_device_name = v.device_name::bigint;

-- ---------- Workflow repair: the status history is the source of truth ---
CREATE TABLE stg.workflow AS
WITH hist AS (
    SELECT source_org_id, source_incident_id, sequence_no::int AS n, to_status, changed_at::timestamptz AS changed_at
    FROM raw.model_status_history
), latest AS (
    SELECT DISTINCT ON (source_org_id, source_incident_id) source_org_id, source_incident_id, to_status AS true_status
    FROM hist ORDER BY source_org_id, source_incident_id, n DESC
), times AS (
    SELECT source_org_id, source_incident_id,
           max(changed_at) FILTER (WHERE to_status = 'Resolved') AS h_resolved
    FROM hist GROUP BY 1, 2
)
SELECT m.*, l.true_status,
       CASE WHEN l.true_status IN ('Resolved','Closed') THEN t.h_resolved END AS true_resolved_at,
       CASE WHEN m.current_status <> l.true_status THEN 'Status differs from history'
            WHEN m.resolved_at::timestamptz < i.detected_at THEN 'Resolved before detected'
            WHEN m.resolved_at IS NULL AND l.true_status IN ('Resolved','Closed') THEN 'Closed without a resolved time'
       END AS issue
FROM raw.model_incidents m
JOIN latest l USING (source_org_id, source_incident_id)
JOIN times t  USING (source_org_id, source_incident_id)
JOIN stg.incidents i ON i.source_org_id = m.source_org_id::int AND i.source_incident_id = m.source_incident_id::bigint;

INSERT INTO dq.issue_log (source, issue, unit, affected, total, treatment, origin)
SELECT 'Workflow', k.issue, 'incidents', count(w.issue), (SELECT count(*) FROM stg.workflow), 'Repaired from the status history', 'Planted'
FROM (VALUES ('Status differs from history'), ('Resolved before detected'), ('Closed without a resolved time')) k(issue)
LEFT JOIN stg.workflow w ON w.issue = k.issue
GROUP BY k.issue;

-- ---------- Incidents and everything below them -----------------------
INSERT INTO core.security_incidents (organization_id, source_incident_id, triage_grade, category_id, detected_at, last_alert_at,
    asset_id, severity, sla_policy_id, handling_mode, assigned_analyst_id, current_status,
    occurred_at, acknowledged_at, contained_at, resolved_at, closed_at)
SELECT o.organization_id, i.source_incident_id, i.triage_grade, c.category_id, i.detected_at, i.last_alert_at,
       a.asset_id, w.severity, s.sla_policy_id, w.handling_mode, an.analyst_id, w.true_status,
       w.occurred_at::timestamptz, w.acknowledged_at::timestamptz, w.contained_at::timestamptz, w.true_resolved_at, w.closed_at::timestamptz
FROM stg.incidents i
JOIN stg.workflow w ON w.source_org_id::int = i.source_org_id AND w.source_incident_id::bigint = i.source_incident_id
JOIN core.organizations o     ON o.source_org_id = i.source_org_id
JOIN core.threat_categories c ON c.category_name = i.category
JOIN core.sla_policies s      ON s.service_tier = o.service_tier AND s.severity = w.severity
LEFT JOIN core.assets a       ON a.organization_id = o.organization_id AND a.source_device_name = i.device_name
LEFT JOIN core.security_analysts an ON an.employee_code = w.analyst_code
ORDER BY i.detected_at, o.organization_id, i.source_incident_id;

CREATE TEMP TABLE inc_key AS
SELECT i.incident_id, o.organization_id, o.source_org_id, i.source_incident_id
FROM core.security_incidents i JOIN core.organizations o USING (organization_id);
CREATE INDEX ON inc_key (source_org_id, source_incident_id);
ANALYZE inc_key;

INSERT INTO core.incident_alerts (incident_id, source_alert_id, alert_at, detector_id, alert_title_id, category_id, remediation_action)
SELECT k.incident_id, a.source_alert_id, a.alert_at, a.detector_id, a.alert_title_id, c.category_id, a.remediation_action
FROM stg.alerts a JOIN inc_key k USING (source_org_id, source_incident_id)
JOIN core.threat_categories c ON c.category_name = a.category
ORDER BY a.alert_at, k.incident_id, a.source_alert_id;

CREATE TEMP TABLE alert_key AS
SELECT ia.incident_alert_id, k.source_org_id, k.source_incident_id, k.organization_id, ia.source_alert_id
FROM core.incident_alerts ia JOIN inc_key k USING (incident_id);
CREATE INDEX ON alert_key (source_org_id, source_incident_id, source_alert_id);
ANALYZE alert_key;

INSERT INTO core.alert_techniques
SELECT k.incident_alert_id, t.technique_id
FROM stg.alert_techniques t
JOIN alert_key k USING (source_org_id, source_incident_id, source_alert_id)
JOIN core.attack_techniques USING (technique_id);            -- unknown IDs were logged and are dropped here

INSERT INTO core.threat_intelligence (indicator_type, source_value_id)
SELECT 'IP', ip_address FROM stg.evidence WHERE ip_address IS NOT NULL
UNION SELECT 'URL', url FROM stg.evidence WHERE url IS NOT NULL
UNION SELECT 'File Hash', sha256 FROM stg.evidence WHERE sha256 IS NOT NULL
ORDER BY 1, 2;

INSERT INTO core.alert_evidence (incident_alert_id, entity_type, evidence_role, asset_id, intel_id, threat_family, suspicion_level, last_verdict, country_code_id)
SELECT k.incident_alert_id, e.entity_type, e.evidence_role, a.asset_id, ti.intel_id, e.threat_family, e.suspicion_level, e.last_verdict, e.country_code_id
FROM stg.evidence e
JOIN alert_key k USING (source_org_id, source_incident_id, source_alert_id)
LEFT JOIN core.assets a ON a.organization_id = k.organization_id AND a.source_device_name = e.device_name
LEFT JOIN core.threat_intelligence ti
       ON ti.indicator_type  = CASE WHEN e.ip_address IS NOT NULL THEN 'IP' WHEN e.url IS NOT NULL THEN 'URL' WHEN e.sha256 IS NOT NULL THEN 'File Hash' END
      AND ti.source_value_id = COALESCE(e.ip_address, e.url, e.sha256)
ORDER BY e.row_id;

INSERT INTO core.incident_status_history (incident_id, sequence_no, from_status, to_status, changed_at, changed_by)
SELECT k.incident_id, h.sequence_no::smallint, h.from_status, h.to_status, h.changed_at::timestamptz, a.analyst_id
FROM raw.model_status_history h
JOIN inc_key k ON k.source_org_id = h.source_org_id::int AND k.source_incident_id = h.source_incident_id::bigint
LEFT JOIN core.security_analysts a ON a.employee_code = h.changed_by
ORDER BY 1, 2;

INSERT INTO core.incident_events (incident_id, event_type, event_at, analyst_id, old_value, new_value)
SELECT k.incident_id, e.event_type, e.event_at::timestamptz, a.analyst_id, e.old_value, e.new_value
FROM raw.model_events e
JOIN inc_key k ON k.source_org_id = e.source_org_id::int AND k.source_incident_id = e.source_incident_id::bigint
LEFT JOIN core.security_analysts a ON a.employee_code = e.analyst_code
ORDER BY 1, 3;
COMMIT;
ANALYZE;
