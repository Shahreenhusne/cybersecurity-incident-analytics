-- =====================================================================
-- 01b_test_schema.sql : proves the schema accepts good rows and rejects
-- bad ones, and that every column declares where its data comes from.
-- Runs on an EMPTY schema in one transaction, then rolls back.
-- Usage: psql -d soc_analytics -v ON_ERROR_STOP=1 -f sql/01b_test_schema.sql
-- =====================================================================
BEGIN;
SET search_path = core, public;

DO $$
DECLARE n int;
BEGIN
  SELECT count(*) INTO n FROM v_column_provenance
  WHERE provenance IS NULL OR provenance NOT IN ('REAL','DERIVED','MODELLED','KEY');
  IF n > 0 THEN RAISE EXCEPTION 'FAIL  % columns have no provenance tag', n; END IF;
  RAISE NOTICE 'PASS  every column has a provenance tag';
END $$;

INSERT INTO organizations VALUES (1,101,'Client 0001','Gold'),(2,102,'Client 0002','Bronze');
INSERT INTO departments VALUES (1,'Finance',1);
INSERT INTO assets VALUES (1,1,5001,3,1,'Server','Windows',1,true),(2,2,5001,3,1,'Laptop','Windows',3,false);
INSERT INTO threat_categories VALUES (1,'InitialAccess','Intrusion');
INSERT INTO attack_techniques VALUES ('T1078','Valid Accounts',NULL,'initial-access',true),('T1078.004','Cloud Accounts','T1078','initial-access',true);
INSERT INTO security_analysts VALUES (1,'SOC-001','Test Lead','Lead','Day',NULL),(2,'SOC-002','Test Analyst','L1','Day',1);
INSERT INTO sla_policies VALUES (1,'Gold','High',30,240,1440),(2,'Gold','Low',240,1440,5760);
INSERT INTO vulnerabilities VALUES ('CVE-2024-0001','V','P','Test row','2024-01-01','2024-01-22',false);
INSERT INTO security_incidents VALUES
 (1,1,9001,'True Positive',1,'2024-06-01 09:00Z','2024-06-01 11:00Z',1,'High',1,'Analyst',2,'Closed',
  '2024-06-01 08:00Z','2024-06-01 09:20Z','2024-06-01 12:00Z','2024-06-02 08:00Z','2024-06-03 08:00Z'),
 (2,1,9002,NULL,1,'2024-06-01 09:00Z','2024-06-01 09:00Z',NULL,'High',1,'Analyst',NULL,'New',NULL,NULL,NULL,NULL,NULL),
 (3,2,9001,'False Positive',1,'2024-06-01 09:00Z','2024-06-01 09:00Z',2,'High',1,'Automated',NULL,'Resolved',
  NULL,NULL,NULL,'2024-06-01 09:05Z',NULL);
INSERT INTO incident_alerts VALUES (1,1,7001,'2024-06-01 09:00Z',10,20,1,NULL);
INSERT INTO incident_status_history VALUES (1,1,1,NULL,'New','2024-06-01 09:00Z',NULL);

CREATE TEMP TABLE bad (rule text, stmt text);
INSERT INTO bad VALUES
('Incident linked to another client''s asset', $$UPDATE security_incidents SET asset_id=2 WHERE incident_id=1$$),
('SLA policy does not match severity',      $$UPDATE security_incidents SET sla_policy_id=2 WHERE incident_id=1$$),
('Two SLA policies for one tier and severity', $$INSERT INTO sla_policies VALUES (9,'Gold','High',10,20,30)$$),
('SLA targets in the wrong order',          $$UPDATE sla_policies SET ack_minutes=9999 WHERE sla_policy_id=1$$),
('Automated incident with an analyst',      $$UPDATE security_incidents SET assigned_analyst_id=2 WHERE incident_id=3$$),
('Triage grade not standardised',           $$UPDATE security_incidents SET triage_grade='TruePositive' WHERE incident_id=1$$),
('Resolved before detected',                $$UPDATE security_incidents SET resolved_at='2024-05-31Z' WHERE incident_id=1$$),
('Occurred after detected',                 $$UPDATE security_incidents SET occurred_at='2024-06-01 10:00Z' WHERE incident_id=1$$),
('Last alert before first alert',           $$UPDATE security_incidents SET last_alert_at='2024-05-31Z' WHERE incident_id=2$$),
('Resolved before the last alert',         $$UPDATE security_incidents SET last_alert_at='2024-06-02 09:00Z' WHERE incident_id=1$$),
('Closed status without a resolved time',   $$UPDATE security_incidents SET resolved_at=NULL, closed_at=NULL WHERE incident_id=1$$),
('Open status with a resolved time',        $$UPDATE security_incidents SET current_status='Investigating', closed_at=NULL WHERE incident_id=1$$),
('Same incident loaded twice for a client', $$UPDATE security_incidents SET source_incident_id=9001 WHERE incident_id=2$$),
('Same alert loaded twice in an incident',  $$INSERT INTO incident_alerts VALUES (2,1,7001,'2024-06-01 09:00Z',10,20,1,NULL)$$),
('Technique that is not in MITRE ATT&CK',   $$INSERT INTO alert_techniques VALUES (1,'T9999')$$),
('Malformed CVE number',                    $$UPDATE vulnerabilities SET cve_id='CVE-24-1'$$),
('Status change to the same status',        $$INSERT INTO incident_status_history VALUES (2,1,2,'New','New','2024-06-01 10:00Z',NULL)$$),
('Second status row without from_status',   $$INSERT INTO incident_status_history VALUES (3,1,2,NULL,'Closed','2024-06-01 10:00Z',NULL)$$),
('Analyst who manages themselves',          $$UPDATE security_analysts SET manager_id=2 WHERE analyst_id=2$$);

DO $$
DECLARE r record; ok boolean; n int := 0;
BEGIN
  FOR r IN SELECT * FROM bad LOOP
    ok := false;
    BEGIN
      EXECUTE r.stmt;
    EXCEPTION WHEN check_violation OR unique_violation OR foreign_key_violation THEN
      ok := true; n := n + 1;
      RAISE NOTICE 'PASS  rejected: %', r.rule;
    END;
    IF NOT ok THEN RAISE EXCEPTION 'FAIL  accepted bad data: %', r.rule; END IF;
  END LOOP;
  RAISE NOTICE 'ALL % BAD-DATA CHECKS PASSED', n;
END $$;
ROLLBACK;
