-- =====================================================================
-- 03_clean_real_data.sql : profiles and cleans the real data.
-- raw -> stg (typed, cleaned), with every problem counted in dq.issue_log.
-- =====================================================================
SET client_min_messages = warning;
SET TimeZone = 'UTC';
DROP SCHEMA IF EXISTS stg CASCADE;
DROP SCHEMA IF EXISTS dq CASCADE;
CREATE SCHEMA stg;
CREATE SCHEMA dq;

CREATE TABLE dq.issue_log (
    issue_id     integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source       varchar(20)  NOT NULL,
    issue        varchar(120) NOT NULL,
    unit         varchar(20)  NOT NULL,
    affected     bigint       NOT NULL,
    total        bigint       NOT NULL,
    pct          numeric(6,2) GENERATED ALWAYS AS (round(100.0 * affected / NULLIF(total, 0), 2)) STORED,
    treatment    varchar(200) NOT NULL,
    origin       varchar(10)  NOT NULL CHECK (origin IN ('Real','Planted'))
);

-- GUIDE has no blanks for missing IDs. Each column uses one filler number.
CREATE TABLE stg.filler_values (column_name text PRIMARY KEY, filler text NOT NULL);
INSERT INTO stg.filler_values VALUES
    ('device_name','153085'), ('sha256','138268'), ('ip_address','360606'),
    ('url','160396'), ('os_family','5'), ('country_code','242');

-- 1. Remove exact duplicates (judged on the full source row), convert types,
--    turn fillers into NULL.
CREATE TABLE stg.evidence AS
WITH numbered AS (
    SELECT *, ROW_NUMBER() OVER (PARTITION BY source_row_hash ORDER BY row_id) AS copy_no
    FROM raw.guide_evidence
), f AS (
    SELECT max(filler) FILTER (WHERE column_name = 'device_name')  AS device_name,
           max(filler) FILTER (WHERE column_name = 'sha256')       AS sha256,
           max(filler) FILTER (WHERE column_name = 'ip_address')   AS ip_address,
           max(filler) FILTER (WHERE column_name = 'url')          AS url,
           max(filler) FILTER (WHERE column_name = 'os_family')    AS os_family,
           max(filler) FILTER (WHERE column_name = 'country_code') AS country_code
    FROM stg.filler_values
)
SELECT n.row_id,
       n.org_id::int            AS source_org_id,
       n.incident_id::bigint    AS source_incident_id,
       n.alert_id::bigint       AS source_alert_id,
       n.alert_time::timestamptz AS alert_at,
       n.detector_id::int       AS detector_id,
       n.alert_title::int       AS alert_title_id,
       n.category,
       n.mitre_techniques,
       CASE n.incident_grade WHEN 'TruePositive'   THEN 'True Positive'
                             WHEN 'BenignPositive' THEN 'Benign Positive'
                             WHEN 'FalsePositive'  THEN 'False Positive' END AS triage_grade,
       n.action_grouped         AS remediation_action,
       n.entity_type, n.evidence_role, n.threat_family, n.suspicion_level,
       CASE WHEN n.last_verdict LIKE 'DomainPII%' THEN NULL ELSE n.last_verdict END AS last_verdict,
       NULLIF(n.device_name,  f.device_name)::bigint  AS device_name,
       NULLIF(n.sha256,       f.sha256)::bigint       AS sha256,
       NULLIF(n.ip_address,   f.ip_address)::bigint   AS ip_address,
       NULLIF(n.url,          f.url)::bigint          AS url,
       NULLIF(n.os_family,    f.os_family)::int       AS os_family,
       NULLIF(n.country_code, f.country_code)::int    AS country_code_id
FROM numbered n CROSS JOIN f
WHERE n.copy_no = 1;

-- 2. Keep incidents first seen inside the two full weeks; cut off at the snapshot.
CREATE TABLE stg.period AS
SELECT timestamptz '2024-06-03 00:00Z' AS window_start, timestamptz '2024-06-17 00:00Z' AS snapshot_at;

CREATE TABLE stg.incident_scope AS
SELECT source_org_id, source_incident_id, min(alert_at) AS first_alert_at,
       CASE WHEN min(alert_at) < p.window_start THEN 'Before window'
            WHEN min(alert_at) >= p.snapshot_at THEN 'After snapshot'
            ELSE 'In scope' END AS scope
FROM stg.evidence CROSS JOIN stg.period p
GROUP BY source_org_id, source_incident_id, p.window_start, p.snapshot_at;

INSERT INTO dq.issue_log (source, issue, unit, affected, total, treatment, origin)
SELECT 'GUIDE', 'Exact duplicate of another full source row', 'evidence rows',
       (SELECT count(*) FROM raw.guide_evidence) - (SELECT count(*) FROM stg.evidence),
       (SELECT count(*) FROM raw.guide_evidence), 'Removed with ROW_NUMBER, first copy kept', 'Real'
UNION ALL
SELECT 'GUIDE', 'Incident first seen before the two-week window', 'incidents',
       count(*) FILTER (WHERE scope = 'Before window'), count(*), 'Excluded; the data before 3 June is only a thin tail', 'Real'
FROM stg.incident_scope
UNION ALL
SELECT 'GUIDE', 'Incident first seen after the snapshot', 'incidents',
       count(*) FILTER (WHERE scope = 'After snapshot'), count(*), 'Excluded; 17 June is a partial day', 'Real'
FROM stg.incident_scope
UNION ALL
SELECT 'GUIDE', 'Evidence later than the snapshot on an in-scope incident', 'evidence rows',
       count(*) FILTER (WHERE e.alert_at >= p.snapshot_at), count(*), 'Excluded; it was not known at the snapshot', 'Real'
FROM stg.evidence e JOIN stg.incident_scope s USING (source_org_id, source_incident_id) CROSS JOIN stg.period p
WHERE s.scope = 'In scope';

DELETE FROM stg.evidence e
USING stg.incident_scope s, stg.period p
WHERE (s.source_org_id, s.source_incident_id) = (e.source_org_id, e.source_incident_id)
  AND (s.scope <> 'In scope' OR e.alert_at >= p.snapshot_at);
CREATE INDEX ON stg.evidence (source_org_id, source_incident_id, source_alert_id);
ANALYZE stg.evidence;

-- 3. One row per alert within an incident
CREATE TABLE stg.alerts AS
SELECT source_org_id, source_incident_id, source_alert_id,
       min(alert_at) AS alert_at, min(detector_id) AS detector_id, min(alert_title_id) AS alert_title_id,
       min(category) AS category, min(mitre_techniques) AS mitre_techniques,
       max(remediation_action) AS remediation_action,
       count(DISTINCT (alert_at, detector_id, alert_title_id, category, mitre_techniques)) AS versions
FROM stg.evidence
GROUP BY 1, 2, 3;

-- 4. One row per incident. Category = first alert; asset = first device seen.
CREATE TABLE stg.incidents AS
WITH first_alert AS (
    SELECT DISTINCT ON (source_org_id, source_incident_id) source_org_id, source_incident_id, category
    FROM stg.alerts ORDER BY source_org_id, source_incident_id, alert_at, source_alert_id
), first_device AS (
    SELECT DISTINCT ON (source_org_id, source_incident_id) source_org_id, source_incident_id, device_name
    FROM stg.evidence WHERE device_name IS NOT NULL
    ORDER BY source_org_id, source_incident_id, alert_at, (evidence_role = 'Impacted') DESC, row_id
), totals AS (
    SELECT source_org_id, source_incident_id, min(alert_at) AS detected_at, max(alert_at) AS last_alert_at,
           count(*) AS alert_count
    FROM stg.alerts GROUP BY 1, 2
), grades AS (
    SELECT source_org_id, source_incident_id, max(triage_grade) AS triage_grade,
           count(DISTINCT triage_grade) AS grade_count
    FROM stg.evidence GROUP BY 1, 2
)
SELECT t.*, fa.category, fd.device_name, g.triage_grade, g.grade_count
FROM totals t
JOIN first_alert fa USING (source_org_id, source_incident_id)
JOIN grades g        USING (source_org_id, source_incident_id)
LEFT JOIN first_device fd USING (source_org_id, source_incident_id);

CREATE TABLE stg.assets AS
SELECT source_org_id, device_name, min(os_family) AS os_family
FROM stg.evidence WHERE device_name IS NOT NULL GROUP BY 1, 2;

CREATE TABLE stg.alert_techniques AS
SELECT DISTINCT source_org_id, source_incident_id, source_alert_id, trim(t.technique_id) AS technique_id
FROM stg.alerts CROSS JOIN LATERAL regexp_split_to_table(mitre_techniques, ';') AS t(technique_id)
WHERE trim(t.technique_id) <> '';

-- 5. Log what remains imperfect in the in-scope data
INSERT INTO dq.issue_log (source, issue, unit, affected, total, treatment, origin)
SELECT 'GUIDE', 'Incident without a triage grade', 'incidents', count(*) FILTER (WHERE triage_grade IS NULL), count(*),
       'Kept as NULL; left out of false positive rate', 'Real' FROM stg.incidents
UNION ALL
SELECT 'GUIDE', 'Incident with conflicting triage grades', 'incidents', count(*) FILTER (WHERE grade_count > 1), count(*),
       'None expected; the load stops if any appear', 'Real' FROM stg.incidents
UNION ALL
SELECT 'GUIDE', 'Incident with no device in its evidence', 'incidents', count(*) FILTER (WHERE device_name IS NULL), count(*),
       'Kept as NULL; asset analysis states its coverage', 'Real' FROM stg.incidents
UNION ALL
SELECT 'GUIDE', 'Alert recorded with conflicting details', 'alerts', count(*) FILTER (WHERE versions > 1), count(*),
       'None expected; the load stops if any appear', 'Real' FROM stg.alerts
UNION ALL
SELECT 'GUIDE', 'Alert ID attached to more than one incident of a client', 'alert IDs', count(*) FILTER (WHERE n > 1), count(*),
       'Kept, as the source links them; count DISTINCT alert IDs, and ignore such pairs for recurrence', 'Real'
FROM (SELECT count(*) AS n FROM stg.alerts GROUP BY source_org_id, source_alert_id) x
UNION ALL
SELECT 'GUIDE', 'Alert without a MITRE technique', 'alerts', count(*) FILTER (WHERE mitre_techniques IS NULL), count(*),
       'Kept; technique charts state their coverage', 'Real' FROM stg.alerts
UNION ALL
SELECT 'GUIDE', 'Technique ID not in MITRE ATT&CK Enterprise', 'alert links', count(*) FILTER (WHERE a.technique_id IS NULL), count(*),
       'Link rejected', 'Real' FROM stg.alert_techniques t LEFT JOIN raw.attack_techniques a USING (technique_id)
UNION ALL
SELECT 'GUIDE', 'Technique since revoked or deprecated by MITRE', 'alert links', count(*) FILTER (WHERE a.is_current = 'False'), count(*),
       'Kept and flagged with is_current = false', 'Real' FROM stg.alert_techniques t LEFT JOIN raw.attack_techniques a USING (technique_id)
UNION ALL
SELECT 'GUIDE', 'Evidence row naming more than one indicator', 'evidence rows',
       count(*) FILTER (WHERE num_nonnulls(ip_address, url, sha256) > 1), count(*), 'First kept, in the order IP, URL, file', 'Real' FROM stg.evidence
UNION ALL
SELECT 'GUIDE', 'Verdict column holds a hashed domain, not a verdict', 'evidence rows',
       count(*) FILTER (WHERE last_verdict LIKE 'DomainPII%'), count(*), 'Set to NULL', 'Real' FROM raw.guide_evidence
UNION ALL
SELECT 'GUIDE', 'Filler number instead of a missing value: ' || v.col, 'evidence rows',
       count(*) FILTER (WHERE v.val = fv.filler), count(*), 'Set to NULL', 'Real'
FROM raw.guide_evidence g
CROSS JOIN LATERAL (VALUES ('device_name', g.device_name), ('sha256', g.sha256), ('ip_address', g.ip_address),
                           ('url', g.url), ('os_family', g.os_family), ('country_code', g.country_code)) v(col, val)
JOIN stg.filler_values fv ON fv.column_name = v.col
GROUP BY v.col;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM stg.incidents WHERE grade_count > 1) THEN RAISE EXCEPTION 'Conflicting triage grades'; END IF;
    IF EXISTS (SELECT 1 FROM stg.alerts WHERE versions > 1) THEN RAISE EXCEPTION 'Conflicting alert details'; END IF;
END $$;

-- 6. Hand the cleaned facts to the Python workflow model
\copy (SELECT source_org_id, source_incident_id, detected_at, last_alert_at, alert_count, category, triage_grade, device_name FROM stg.incidents ORDER BY detected_at, source_org_id, source_incident_id) TO 'data/model/in_incidents.csv' WITH (FORMAT csv, HEADER)
\copy (SELECT source_org_id, device_name, os_family FROM stg.assets ORDER BY 1, 2) TO 'data/model/in_assets.csv' WITH (FORMAT csv, HEADER)

SELECT source, issue, affected, total, pct, treatment FROM dq.issue_log ORDER BY issue_id;
