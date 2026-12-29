-- Threat intelligence analysis. Run after 06_reporting_view.sql.
SET TimeZone = 'UTC';

-- @Q08 Quality of each threat category
-- @data Real
-- @uses Conditional aggregation, RANK, HAVING
-- @question Which threat categories are mostly real, and which mostly waste time?
-- @logic Rates use graded incidents only. Categories under 100 graded incidents are dropped because their rates are unstable.
-- @finding 92.4% of ransomware incidents are confirmed, so they deserve immediate attention. Only 3.4% of exfiltration incidents are, although it is a large category. Its rules need tuning more than its analysts need speed.
SELECT category_name, count(triage_grade) AS graded,
       round(100.0 * count(*) FILTER (WHERE is_confirmed) / count(triage_grade), 1) AS confirmed_pct,
       round(100.0 * count(*) FILTER (WHERE is_false_positive) / count(triage_grade), 1) AS false_positive_pct,
       RANK() OVER (ORDER BY 1.0 * count(*) FILTER (WHERE is_confirmed) / count(triage_grade) DESC) AS confirmed_rank
FROM rpt.v_incident GROUP BY 1 HAVING count(triage_grade) >= 100 ORDER BY confirmed_rank;

-- @Q09 Detectors that create the most false positives
-- @data Real
-- @uses DISTINCT to control grain, DENSE_RANK, scalar subquery
-- @question Which detectors should be tuned first?
-- @logic An incident with ten alerts from one detector must count once, so incident and detector pairs are made distinct first. The share is of all false positive incidents. Shares can overlap, because an incident may involve several detectors.
-- @finding Detector 0 alone is involved in 19.5% of all false positive incidents. Detectors 173, 192 and 328 were wrong every time, but each runs at a single client.
WITH pairs AS (
    SELECT DISTINCT a.detector_id, v.incident_id, v.organization_id, v.is_false_positive
    FROM core.incident_alerts a JOIN rpt.v_incident v USING (incident_id) WHERE v.triage_grade IS NOT NULL
)
SELECT DENSE_RANK() OVER (ORDER BY count(*) FILTER (WHERE is_false_positive) DESC) AS noise_rank,
       detector_id, count(*) AS incidents, count(DISTINCT organization_id) AS clients,
       count(*) FILTER (WHERE is_false_positive) AS false_positives,
       round(100.0 * count(*) FILTER (WHERE is_false_positive) / count(*), 1) AS false_positive_pct,
       round(100.0 * count(*) FILTER (WHERE is_false_positive)
             / (SELECT count(*) FROM rpt.v_incident WHERE is_false_positive), 1) AS share_of_all_fp_pct
FROM pairs GROUP BY detector_id ORDER BY noise_rank, detector_id LIMIT 10;

-- @Q10 Is a noisy detector noisy everywhere?
-- @data Real
-- @uses Chained CTEs, two-level aggregation, HAVING
-- @question Should a detector be tuned for all clients or only for some?
-- @logic The false positive rate is calculated per client for the noisiest detectors, using clients with at least 20 incidents. Counting clients above 80% and below 20% shows whether the problem is global or local.
-- @finding Noise is mostly local. Detector 0 is mostly false at 8 of 15 clients but mostly useful at 3. Detector 2 is mostly useful at 14 of 18. Switching a detector off everywhere would lose real detections, so tuning must be done per client.
WITH pairs AS (
    SELECT DISTINCT a.detector_id, v.incident_id, v.organization_id, v.is_false_positive::int AS fp
    FROM core.incident_alerts a JOIN rpt.v_incident v USING (incident_id) WHERE v.triage_grade IS NOT NULL
), per_client AS (
    SELECT detector_id, organization_id, count(*) AS n, 100.0 * avg(fp) AS fp_pct FROM pairs GROUP BY 1, 2 HAVING count(*) >= 20
), noisiest AS (
    SELECT detector_id, sum(fp) AS fps FROM pairs GROUP BY 1 ORDER BY 2 DESC LIMIT 8
)
SELECT detector_id, n.fps AS false_positives, count(*) AS clients_tested,
       count(*) FILTER (WHERE fp_pct >= 80) AS clients_mostly_false,
       count(*) FILTER (WHERE fp_pct <= 20) AS clients_mostly_useful,
       round(min(fp_pct)) AS lowest_pct, round(max(fp_pct)) AS highest_pct
FROM per_client JOIN noisiest n USING (detector_id) GROUP BY detector_id, n.fps ORDER BY n.fps DESC;

-- @Q11 MITRE techniques rolled up to their parent
-- @data Real
-- @uses Recursive CTE, multiple joins, COUNT DISTINCT
-- @question Which attack techniques dominate confirmed incidents?
-- @logic The recursive CTE walks from each parent technique down to its sub-techniques, carrying the parent ID. An incident tagged with both T1078 and T1078.004 is counted once for T1078.
-- @finding Phishing appears in 80.3% of confirmed incidents that carry a technique. No other technique passes 6%. About 65% of alerts have no technique, so this describes tagged incidents only.
WITH RECURSIVE tree AS (
    SELECT technique_id AS root_id, technique_id FROM core.attack_techniques WHERE parent_technique_id IS NULL
    UNION ALL
    SELECT t.root_id, c.technique_id FROM tree t JOIN core.attack_techniques c ON c.parent_technique_id = t.technique_id
), tagged AS (
    SELECT DISTINCT tree.root_id, at.technique_id, a.incident_id
    FROM core.alert_techniques at JOIN tree USING (technique_id)
    JOIN core.incident_alerts a USING (incident_alert_id)
    JOIN rpt.v_incident v ON v.incident_id = a.incident_id AND v.is_confirmed
)
SELECT g.root_id AS technique, p.technique_name, p.primary_tactic,
       count(DISTINCT incident_id) AS confirmed_incidents,
       count(DISTINCT g.technique_id) FILTER (WHERE g.technique_id <> g.root_id) AS sub_techniques_seen,
       round(100.0 * count(DISTINCT incident_id) / (SELECT count(DISTINCT incident_id) FROM tagged), 1) AS pct_of_tagged
FROM tagged g JOIN core.attack_techniques p ON p.technique_id = g.root_id
GROUP BY 1, 2, 3 ORDER BY confirmed_incidents DESC LIMIT 10;

-- @Q12 Techniques that appear together
-- @data Real
-- @uses Self join, lift calculation, COUNT DISTINCT
-- @question Which technique pairs point to one combined attack?
-- @logic A self join on incident pairs up techniques, and a.id < b.id keeps each pair once. Lift compares the pair count with what chance would give, so common techniques do not win just by being common. Parent and child pairs are removed because they always occur together.
-- @finding Six of the seven pairs have exactly 41 incidents and combine Windows service techniques. That points to one repeated pattern, a malicious Windows service, and not to six separate findings.
WITH it AS (
    SELECT DISTINCT a.incident_id, at.technique_id FROM core.alert_techniques at
    JOIN core.incident_alerts a USING (incident_alert_id) JOIN rpt.v_incident v ON v.incident_id = a.incident_id AND v.is_confirmed
), freq AS (SELECT technique_id, count(*) AS n FROM it GROUP BY 1), total AS (SELECT count(DISTINCT incident_id) AS n FROM it)
SELECT ta.technique_name AS technique_a, tb.technique_name AS technique_b, count(*) AS incidents,
       round(count(*)::numeric * t.n / (fa.n * fb.n), 1) AS lift
FROM it a JOIN it b ON a.incident_id = b.incident_id AND a.technique_id < b.technique_id
JOIN freq fa ON fa.technique_id = a.technique_id JOIN freq fb ON fb.technique_id = b.technique_id
JOIN core.attack_techniques ta ON ta.technique_id = a.technique_id JOIN core.attack_techniques tb ON tb.technique_id = b.technique_id
CROSS JOIN total t
WHERE split_part(a.technique_id, '.', 1) <> split_part(b.technique_id, '.', 1)
GROUP BY 1, 2, t.n, fa.n, fb.n HAVING count(*) >= 40 ORDER BY lift DESC, incidents DESC LIMIT 8;

-- @Q13 Indicators seen at several clients
-- @data Real
-- @uses Multiple joins, HAVING on COUNT DISTINCT, conditional aggregation
-- @question Which indicators are shared across clients, and are they really bad?
-- @logic Sharing alone proves nothing, because a common cloud address can appear everywhere. The confirmed rate of the linked incidents is shown beside it.
-- @finding The most widespread file hash appears at 35 clients, but only 27% of its incidents are confirmed. Several others are below 20%. These are probably common files that attackers and normal users both use. Being shared is not enough reason to block an indicator.
WITH seen AS (
    SELECT DISTINCT e.intel_id, v.incident_id, v.organization_id, v.is_confirmed, v.is_false_positive
    FROM core.alert_evidence e JOIN core.incident_alerts a USING (incident_alert_id) JOIN rpt.v_incident v USING (incident_id)
    WHERE e.intel_id IS NOT NULL
)
SELECT ti.indicator_type, s.intel_id, count(DISTINCT organization_id) AS clients, count(*) AS incidents,
       round(100.0 * count(*) FILTER (WHERE is_confirmed) / count(*)) AS confirmed_pct,
       round(100.0 * count(*) FILTER (WHERE is_false_positive) / count(*)) AS false_positive_pct
FROM seen s JOIN core.threat_intelligence ti USING (intel_id)
GROUP BY 1, 2 HAVING count(DISTINCT organization_id) >= 5 ORDER BY clients DESC, incidents DESC LIMIT 10;

-- @Q14 Early warning from the first client hit
-- @data Real
-- @uses ROW_NUMBER, LEAD, percentile_cont, chained CTEs
-- @question If one client confirms an incident, how often and how soon do its indicators reach another client?
-- @logic The first sighting per client keeps the grade of that same incident, so nothing learned later leaks in. Clients are then put in time order, and LEAD gives the next client's time and grade. Only indicators whose first sighting was in a confirmed incident count.
-- @finding Sharing indicators gives limited warning. Only 3 to 5% reach a second client, and fewer still are confirmed there. When it does happen, a URL gives a median of 2.8 hours, against 2 days or more for IPs and files. URL sharing must be automatic to be useful.
WITH sightings AS (
    SELECT e.intel_id, v.organization_id, a.alert_at, coalesce(v.is_confirmed, false) AS confirmed,
           ROW_NUMBER() OVER (PARTITION BY e.intel_id, v.organization_id ORDER BY a.alert_at, v.incident_id) AS rn
    FROM core.alert_evidence e JOIN core.incident_alerts a USING (incident_alert_id) JOIN rpt.v_incident v USING (incident_id)
    WHERE e.intel_id IS NOT NULL
), ordered AS (
    SELECT *, ROW_NUMBER() OVER w AS client_no, LEAD(alert_at) OVER w AS next_at, LEAD(confirmed) OVER w AS next_confirmed
    FROM sightings WHERE rn = 1 WINDOW w AS (PARTITION BY intel_id ORDER BY alert_at, organization_id)
)
SELECT ti.indicator_type, count(*) AS first_seen_in_confirmed, count(next_at) AS reached_second_client,
       round(100.0 * count(next_at) / count(*), 1) AS spread_pct,
       count(*) FILTER (WHERE next_confirmed) AS also_confirmed_there,
       round((percentile_cont(0.5) WITHIN GROUP (ORDER BY EXTRACT(epoch FROM next_at - alert_at) / 3600) FILTER (WHERE next_confirmed))::numeric, 1) AS median_hours_warning
FROM ordered JOIN core.threat_intelligence ti USING (intel_id)
WHERE client_no = 1 AND confirmed GROUP BY 1 ORDER BY reached_second_client DESC;

-- @Q15 Categories moving up or down
-- @data Real
-- @uses RANK per partition, self join of a CTE, FULL JOIN
-- @question Which threats became more important in week 2?
-- @logic Confirmed incidents are ranked within each week. The CTE is joined to itself on category to compare the weeks. FULL JOIN keeps categories that appear in only one.
-- @finding Impact incidents fell from 177 to 21. Almost all came from one client, so this is a single case ending and not a trend. Malware (+28) and execution (+19) rose slightly.
WITH ranked AS (
    SELECT week_no, category_name, count(*) AS confirmed, RANK() OVER (PARTITION BY week_no ORDER BY count(*) DESC) AS rnk
    FROM rpt.v_incident WHERE is_confirmed GROUP BY 1, 2
)
SELECT category_name, coalesce(a.confirmed, 0) AS week_1, coalesce(b.confirmed, 0) AS week_2,
       coalesce(b.confirmed, 0) - coalesce(a.confirmed, 0) AS change,
       a.rnk AS rank_1, b.rnk AS rank_2, a.rnk - b.rnk AS places_gained
FROM (SELECT * FROM ranked WHERE week_no = 1) a FULL JOIN (SELECT * FROM ranked WHERE week_no = 2) b USING (category_name)
WHERE coalesce(a.confirmed, 0) + coalesce(b.confirmed, 0) >= 50
ORDER BY abs(coalesce(b.confirmed, 0) - coalesce(a.confirmed, 0)) DESC, category_name LIMIT 10;

-- @Q16 How attacks progress from one stage to the next
-- @data Real
-- @uses LAG over partitions, gaps removed with a filter, transition counting
-- @question After a first alert, what usually comes next?
-- @logic Alerts are put in time order within an incident and LAG gives the previous category. Rows where the category did not change are removed. Alerts with the same timestamp have no known order, so they are left out.
-- @finding Suspicious activity and command and control follow each other in both directions, about 22 minutes apart. The other paths have 11 to 14 incidents each and are hints only.
WITH steps AS (
    SELECT a.incident_id, c.category_name, a.alert_at,
           LAG(c.category_name) OVER w AS prev_category, LAG(a.alert_at) OVER w AS prev_at
    FROM core.incident_alerts a JOIN core.threat_categories c USING (category_id)
    JOIN rpt.v_incident v ON v.incident_id = a.incident_id AND v.is_confirmed
    WINDOW w AS (PARTITION BY a.incident_id ORDER BY a.alert_at, a.incident_alert_id)
)
SELECT prev_category || ' -> ' || category_name AS transition, count(*) AS times, count(DISTINCT incident_id) AS incidents,
       round((percentile_cont(0.5) WITHIN GROUP (ORDER BY EXTRACT(epoch FROM alert_at - prev_at) / 60))::numeric) AS median_minutes
FROM steps WHERE prev_category <> category_name AND alert_at > prev_at
GROUP BY 1 HAVING count(DISTINCT incident_id) >= 10 ORDER BY incidents DESC, transition LIMIT 10;

-- @Q17 Can the tool's own verdict be trusted?
-- @data Real
-- @uses Pre-aggregation before joining, MIN over a CASE ranking, LEFT JOIN
-- @question When a tool calls evidence malicious, do analysts agree?
-- @logic Evidence is reduced to one worst verdict per incident before the join, so rows are not multiplied. A first version used three correlated EXISTS checks. It gave the same result but took about 2.7 times as long.
-- @finding A malicious verdict makes confirmation more likely: 37.8% against 14.5% with no verdict. Even so, most incidents with a malicious verdict are not confirmed. It is a good way to order work, but not a reason to close or escalate automatically.
WITH worst AS (
    SELECT a.incident_id, min(CASE e.last_verdict WHEN 'Malicious' THEN 1 WHEN 'Suspicious' THEN 2 WHEN 'NoThreatsFound' THEN 3 END) AS level
    FROM core.incident_alerts a JOIN core.alert_evidence e USING (incident_alert_id) GROUP BY 1
)
SELECT CASE coalesce(w.level, 4) WHEN 1 THEN 'Malicious' WHEN 2 THEN 'Suspicious' WHEN 3 THEN 'No threats found' ELSE 'No verdict' END AS worst_verdict,
       count(*) AS graded_incidents,
       round(100.0 * count(*) FILTER (WHERE is_confirmed) / count(*), 1) AS confirmed_pct,
       round(100.0 * count(*) FILTER (WHERE is_false_positive) / count(*), 1) AS false_positive_pct
FROM rpt.v_incident v LEFT JOIN worst w USING (incident_id) WHERE v.triage_grade IS NOT NULL
GROUP BY coalesce(w.level, 4) ORDER BY coalesce(w.level, 4);
