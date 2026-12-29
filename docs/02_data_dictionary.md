# Data dictionary

Generated from the PostgreSQL catalogue after running `sql/01_create_schema.sql`.

**Source** says where a column comes from. REAL: a public dataset. DERIVED: calculated from real columns. MODELLED: simulated by this project. KEY: surrogate key.

### core.organizations

| Column | Type | Null | Key | Source | Note |
|---|---|---|---|---|---|
| organization_id | integer | no | PK | KEY | Surrogate key |
| source_org_id | integer | no | Unique | REAL | GUIDE OrgId (anonymised) |
| organization_name | varchar(40) | no | Unique | MODELLED | Neutral label such as Client 0042 |
| service_tier | varchar(10) | no |  | MODELLED | Contract level; decides which SLA applies |

### core.departments

| Column | Type | Null | Key | Source | Note |
|---|---|---|---|---|---|
| department_id | smallint | no | PK | KEY | Surrogate key |
| department_name | varchar(60) | no | Unique | MODELLED | Standard list of business functions |
| risk_tier | smallint | no |  | MODELLED | 1 = highest business risk |

### core.assets

| Column | Type | Null | Key | Source | Note |
|---|---|---|---|---|---|
| asset_id | integer | no | PK, Unique (composite) | KEY | Surrogate key |
| organization_id | integer | no | FK to organizations, Unique (composite) | REAL | Client the device was seen in |
| source_device_name | bigint | no | Unique (composite) | REAL | GUIDE DeviceName (anonymised); covers more devices than DeviceId |
| source_os_family | integer | yes |  | REAL | GUIDE OSFamily code; the OS name is not published |
| department_id | smallint | no | FK to departments | MODELLED | Owning department |
| asset_type | varchar(20) | no |  | MODELLED | Device type |
| platform | varchar(20) | no |  | MODELLED | Vendor platform, used to assign vulnerabilities |
| criticality | smallint | no |  | MODELLED | 1 = business critical, 4 = low |
| is_internet_facing | boolean | no |  | MODELLED | Exposure flag |

### core.threat_categories

| Column | Type | Null | Key | Source | Note |
|---|---|---|---|---|---|
| category_id | smallint | no | PK | KEY | Surrogate key |
| category_name | varchar(60) | no | Unique | REAL | GUIDE Category |
| category_group | varchar(30) | no |  | MODELLED | Project grouping into a few reporting families |

### core.attack_techniques

| Column | Type | Null | Key | Source | Note |
|---|---|---|---|---|---|
| technique_id | varchar(12) | no | PK | REAL | MITRE ATT&CK ID |
| technique_name | varchar(120) | no |  | REAL | MITRE ATT&CK name |
| parent_technique_id | varchar(12) | yes | FK to attack_techniques | REAL | Parent of a sub-technique |
| primary_tactic | varchar(40) | no |  | DERIVED | First tactic listed by MITRE; some techniques have several |
| is_current | boolean | no |  | REAL | FALSE when MITRE has revoked or deprecated it |

### core.security_analysts

| Column | Type | Null | Key | Source | Note |
|---|---|---|---|---|---|
| analyst_id | smallint | no | PK | KEY | Surrogate key |
| employee_code | varchar(12) | no | Unique | MODELLED | Fictional employee |
| full_name | varchar(80) | no |  | MODELLED | Fictional employee |
| role_tier | varchar(10) | no |  | MODELLED | L1 to L3, Lead or Manager |
| shift | varchar(10) | no |  | MODELLED | Working shift |
| manager_id | smallint | yes | FK to security_analysts | MODELLED | Reporting line |

### core.sla_policies

| Column | Type | Null | Key | Source | Note |
|---|---|---|---|---|---|
| sla_policy_id | smallint | no | PK, Unique (composite) | KEY | Surrogate key |
| service_tier | varchar(10) | no | Unique (composite) | MODELLED | Contract level |
| severity | varchar(10) | no | Unique (composite) | MODELLED | Severity the target applies to |
| ack_minutes | integer | no |  | MODELLED | Target, minutes from detection |
| contain_minutes | integer | no |  | MODELLED | Target, minutes from detection |
| resolve_minutes | integer | no |  | MODELLED | Target, minutes from detection |

### core.security_incidents

| Column | Type | Null | Key | Source | Note |
|---|---|---|---|---|---|
| incident_id | bigint | no | PK | KEY | Surrogate key |
| organization_id | integer | no | FK to assets, FK to organizations, Unique (composite) | REAL | Client |
| source_incident_id | bigint | no | Unique (composite) | REAL | GUIDE IncidentId, unique within a client |
| triage_grade | varchar(20) | yes |  | REAL | GUIDE IncidentGrade; NULL = not graded |
| category_id | smallint | no | FK to threat_categories | DERIVED | Category of the first alert |
| detected_at | timestamptz | no |  | DERIVED | Time of the first alert (source adds noise) |
| last_alert_at | timestamptz | no |  | DERIVED | Time of the last alert |
| asset_id | integer | yes | FK to assets | DERIVED | First device in the evidence; NULL = no device |
| severity | varchar(10) | no | FK to sla_policies | MODELLED | Rule based on real category and alert count |
| sla_policy_id | smallint | no | FK to sla_policies | MODELLED | Policy for client tier and severity |
| handling_mode | varchar(10) | no |  | MODELLED | Closed by playbook or by an analyst |
| assigned_analyst_id | smallint | yes | FK to security_analysts | MODELLED | NULL when automated or waiting |
| current_status | varchar(15) | no |  | MODELLED | Status at the snapshot time |
| occurred_at | timestamptz | yes |  | MODELLED | Start of activity; needed for MTTD |
| acknowledged_at | timestamptz | yes |  | MODELLED | Workflow time |
| contained_at | timestamptz | yes |  | MODELLED | Workflow time |
| resolved_at | timestamptz | yes |  | MODELLED | Workflow time; cleared while reopened |
| closed_at | timestamptz | yes |  | MODELLED | Workflow time |

### core.incident_alerts

| Column | Type | Null | Key | Source | Note |
|---|---|---|---|---|---|
| incident_alert_id | bigint | no | PK | KEY | Surrogate key |
| incident_id | bigint | no | FK to security_incidents, Unique (composite) | REAL | Incident the alert belongs to |
| source_alert_id | bigint | no | Unique (composite) | REAL | GUIDE AlertId |
| alert_at | timestamptz | no |  | REAL | GUIDE Timestamp (source adds noise) |
| detector_id | integer | no |  | REAL | GUIDE DetectorId |
| alert_title_id | integer | no |  | REAL | GUIDE AlertTitle code; the text is not published |
| category_id | smallint | no | FK to threat_categories | REAL | GUIDE Category |
| remediation_action | varchar(60) | yes |  | REAL | GUIDE ActionGrouped; mostly empty |

### core.alert_techniques

| Column | Type | Null | Key | Source | Note |
|---|---|---|---|---|---|
| incident_alert_id | bigint | no | FK to incident_alerts, PK | REAL | Alert |
| technique_id | varchar(12) | no | FK to attack_techniques, PK | REAL | GUIDE MitreTechniques, split into rows |

### core.threat_intelligence

| Column | Type | Null | Key | Source | Note |
|---|---|---|---|---|---|
| intel_id | integer | no | PK | KEY | Surrogate key |
| indicator_type | varchar(10) | no | Unique (composite) | DERIVED | Which GUIDE column the indicator came from |
| source_value_id | bigint | no | Unique (composite) | REAL | GUIDE IpAddress, Url or Sha256 code (anonymised) |

### core.alert_evidence

| Column | Type | Null | Key | Source | Note |
|---|---|---|---|---|---|
| evidence_id | bigint | no | PK | KEY | Surrogate key |
| incident_alert_id | bigint | no | FK to incident_alerts | REAL | Alert |
| entity_type | varchar(40) | no |  | REAL | GUIDE EntityType |
| evidence_role | varchar(20) | no |  | REAL | GUIDE EvidenceRole |
| asset_id | integer | yes | FK to assets | REAL | Device, when the evidence has one |
| intel_id | integer | yes | FK to threat_intelligence | REAL | Indicator, when the evidence is an IP, URL or file |
| threat_family | varchar(80) | yes |  | REAL | GUIDE ThreatFamily |
| suspicion_level | varchar(20) | yes |  | REAL | GUIDE SuspicionLevel |
| last_verdict | varchar(20) | yes |  | REAL | GUIDE LastVerdict |
| country_code_id | integer | yes |  | REAL | GUIDE CountryCode (anonymised), so no map is possible |

### core.incident_events

| Column | Type | Null | Key | Source | Note |
|---|---|---|---|---|---|
| event_id | bigint | no | PK | KEY | Surrogate key |
| incident_id | bigint | no | FK to security_incidents | MODELLED | Incident the step belongs to |
| event_type | varchar(30) | no |  | MODELLED | Handling step |
| event_at | timestamptz | no |  | MODELLED | Time of the step |
| analyst_id | smallint | yes | FK to security_analysts | MODELLED | NULL when a playbook acted |
| old_value | varchar(60) | yes |  | MODELLED | Previous analyst or tier |
| new_value | varchar(60) | yes |  | MODELLED | New analyst or tier |

### core.incident_status_history

| Column | Type | Null | Key | Source | Note |
|---|---|---|---|---|---|
| status_history_id | bigint | no | PK | KEY | Surrogate key |
| incident_id | bigint | no | FK to security_incidents, Unique (composite) | MODELLED | Incident |
| sequence_no | smallint | no | Unique (composite) | MODELLED | Order of the change |
| from_status | varchar(15) | yes |  | MODELLED | NULL on the first row |
| to_status | varchar(15) | no |  | MODELLED | New status |
| changed_at | timestamptz | no |  | MODELLED | Time of the change |
| changed_by | smallint | yes | FK to security_analysts | MODELLED | NULL when a playbook acted |

### core.vulnerabilities

| Column | Type | Null | Key | Source | Note |
|---|---|---|---|---|---|
| cve_id | varchar(20) | no | PK | REAL | CISA KEV cveID |
| vendor | varchar(80) | no |  | REAL | CISA KEV vendorProject |
| product | varchar(200) | no |  | REAL | CISA KEV product |
| vulnerability_name | varchar(250) | no |  | REAL | CISA KEV vulnerabilityName |
| kev_added_on | date | no |  | REAL | CISA KEV dateAdded |
| kev_due_on | date | no |  | REAL | CISA KEV dueDate |
| used_in_ransomware | boolean | no |  | REAL | TRUE when CISA says Known |

### core.asset_vulnerabilities

| Column | Type | Null | Key | Source | Note |
|---|---|---|---|---|---|
| asset_id | integer | no | FK to assets, PK | MODELLED | Which device has the weakness |
| cve_id | varchar(20) | no | FK to vulnerabilities, PK | MODELLED | Assigned by platform; the CVE itself is real |
| found_on | date | no |  | MODELLED | Scan date |
| remediated_on | date | yes |  | MODELLED | NULL = still open |

