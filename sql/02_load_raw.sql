-- =====================================================================
-- 02_load_raw.sql : loads the public extracts exactly as they arrived.
-- Every column is text and there are no rules, so bad rows can get in and
-- be counted. Run from the repository root (run_pipeline.py does this).
-- =====================================================================
SET client_min_messages = warning;
DROP SCHEMA IF EXISTS raw CASCADE;
CREATE SCHEMA raw;

CREATE TABLE raw.guide_evidence (
    row_id bigint GENERATED ALWAYS AS IDENTITY,
    source_file text, org_id text, incident_id text, alert_id text, alert_time text,
    detector_id text, alert_title text, category text, mitre_techniques text,
    incident_grade text, action_grouped text, entity_type text, evidence_role text,
    device_name text, sha256 text, ip_address text, url text, threat_family text,
    os_family text, suspicion_level text, last_verdict text, country_code text,
    source_row_hash text
);
\copy raw.guide_evidence (source_file, org_id, incident_id, alert_id, alert_time, detector_id, alert_title, category, mitre_techniques, incident_grade, action_grouped, entity_type, evidence_role, device_name, sha256, ip_address, url, threat_family, os_family, suspicion_level, last_verdict, country_code, source_row_hash) FROM 'data/extract/guide_evidence.csv' WITH (FORMAT csv, HEADER)

CREATE TABLE raw.attack_techniques (
    technique_id text, technique_name text, parent_technique_id text, primary_tactic text, is_current text);
\copy raw.attack_techniques FROM 'data/extract/attack_techniques.csv' WITH (FORMAT csv, HEADER)

CREATE TABLE raw.kev (
    cve_id text, vendor text, product text, vulnerability_name text,
    date_added text, due_date text, ransomware_use text);
\copy raw.kev FROM 'data/extract/kev.csv' WITH (FORMAT csv, HEADER)

ANALYZE raw.guide_evidence;
