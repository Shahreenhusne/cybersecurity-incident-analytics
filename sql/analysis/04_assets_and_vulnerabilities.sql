-- Asset and vulnerability analysis.
SET TimeZone = 'UTC';

-- @Q28 Recurrence rate by category
-- @data Real
-- @uses Self join as a semi-join (EXISTS), ROLLUP, date-range predicate
-- @question Which threats come back on the same device?
-- @logic A week 2 confirmed incident counts as a repeat if the same asset had a confirmed incident of the same category 1 to 7 days earlier. Week 1 is not measured, as it has no full week before it. Pairs that share an alert are one event recorded twice and are ignored.
-- @finding 22.5% of confirmed week 2 incidents repeat an earlier one on the same device. Impact is highest at 90%, but all 20 incidents belong to one client, so it is not a general rate. Command and control (25.9% of 355) is the firmer finding: the first clean-up is often incomplete.
WITH c AS (SELECT * FROM rpt.v_incident WHERE is_confirmed AND asset_id IS NOT NULL), tested AS (
    SELECT w.*, EXISTS (
        SELECT 1 FROM c p WHERE p.asset_id = w.asset_id AND p.category_id = w.category_id
          AND p.detected_at BETWEEN w.detected_at - interval '7 days' AND w.detected_at - interval '1 day'
          AND NOT EXISTS (SELECT 1 FROM core.incident_alerts a JOIN core.incident_alerts b USING (source_alert_id)
                          WHERE a.incident_id = w.incident_id AND b.incident_id = p.incident_id)) AS is_repeat
    FROM c w WHERE w.week_no = 2)
SELECT coalesce(category_name, 'All categories') AS category, count(*) AS tested, count(*) FILTER (WHERE is_repeat) AS repeats,
       round(100.0 * count(*) FILTER (WHERE is_repeat) / count(*), 1) AS recurrence_pct
FROM tested GROUP BY ROLLUP (category_name) HAVING count(*) >= 20 ORDER BY GROUPING(category_name) DESC, recurrence_pct DESC;

-- @Q29 Waves of incidents on one device
-- @data Real
-- @uses Gaps and islands (LAG + running SUM), chained CTEs
-- @question Which devices are hit in long, continuous waves?
-- @logic An incident starts a new wave if more than 24 hours passed since the last one on that device. A running sum of those starts gives every wave its own number, which can then be grouped.
-- @finding The eight largest waves contain 1,943 incidents and not one was confirmed. One device raised 478 in 4.4 days. These are faulty rules or expected behaviour, and each needs one fix instead of hundreds of tickets.
WITH flagged AS (
    SELECT asset_id, organization_name, incident_id, detected_at, is_confirmed,
           CASE WHEN detected_at - LAG(detected_at) OVER w <= interval '24 hours' THEN 0 ELSE 1 END AS starts_wave
    FROM rpt.v_incident WHERE asset_id IS NOT NULL WINDOW w AS (PARTITION BY asset_id ORDER BY detected_at, incident_id)
), waves AS (
    SELECT *, SUM(starts_wave) OVER (PARTITION BY asset_id ORDER BY detected_at, incident_id) AS wave_no FROM flagged
)
SELECT asset_id, organization_name, wave_no, count(*) AS incidents,
       round((EXTRACT(epoch FROM max(detected_at) - min(detected_at)) / 86400)::numeric, 1) AS days_long,
       round(100.0 * count(*) FILTER (WHERE is_confirmed) / count(*)) AS confirmed_pct
FROM waves GROUP BY 1, 2, 3 ORDER BY incidents DESC LIMIT 8;

-- @Q30 How concentrated are incidents on a few devices?
-- @data Real
-- @uses NTILE, window share, two-level aggregation
-- @question Would fixing a small group of devices remove much of the load?
-- @logic Devices with at least one incident are split into ten equal groups by incident count. The share of the top group shows the concentration.
-- @finding The top 10% of devices create 49.6% of device incidents, but only 7.4% of those are confirmed. Devices with one incident are confirmed 25.5% of the time. The devices that shout loudest matter least.
WITH d AS (SELECT asset_id, count(*) AS n, count(*) FILTER (WHERE is_confirmed) AS confirmed FROM rpt.v_incident WHERE asset_id IS NOT NULL GROUP BY 1),
     t AS (SELECT *, NTILE(10) OVER (ORDER BY n DESC, asset_id) AS decile FROM d)
SELECT CASE WHEN decile = 1 THEN 'Top 10% of devices' WHEN decile <= 5 THEN 'Next 40%' ELSE 'Bottom 50%' END AS device_group,
       count(*) AS devices, sum(n) AS incidents, round(100.0 * sum(n) / sum(sum(n)) OVER (), 1) AS pct_of_incidents,
       round(avg(n), 1) AS per_device, round(100.0 * sum(confirmed) / sum(n), 1) AS confirmed_pct
FROM t GROUP BY 1 ORDER BY min(decile);

-- @Q31 Open exploited vulnerabilities by platform
-- @data Real CVEs, modelled links
-- @uses Multiple LEFT JOINs, conditional aggregation, COUNT DISTINCT
-- @question Where are known exploited weaknesses still open?
-- @logic Overdue means open for more than 30 days since it was found. CISA's own due date is not used, because many findings are newer than that date.
-- @finding The vulnerabilities are real and their links to devices are simulated. Windows has the most open findings (2,347). Linux has the highest share of exposed devices (29.7%).
SELECT a.platform, count(DISTINCT a.asset_id) AS assets,
       count(*) FILTER (WHERE av.remediated_on IS NULL AND av.cve_id IS NOT NULL) AS open_findings,
       count(DISTINCT a.asset_id) FILTER (WHERE av.remediated_on IS NULL AND av.cve_id IS NOT NULL) AS assets_exposed,
       round(100.0 * count(DISTINCT a.asset_id) FILTER (WHERE av.remediated_on IS NULL AND av.cve_id IS NOT NULL) / count(DISTINCT a.asset_id), 1) AS exposed_pct,
       count(*) FILTER (WHERE av.remediated_on IS NULL AND av.found_on < p.snapshot_at::date - 30) AS open_over_30_days,
       count(*) FILTER (WHERE av.remediated_on IS NULL AND v.used_in_ransomware) AS open_ransomware_linked
FROM core.assets a CROSS JOIN stg.period p
LEFT JOIN core.asset_vulnerabilities av USING (asset_id) LEFT JOIN core.vulnerabilities v USING (cve_id)
GROUP BY 1 ORDER BY open_findings DESC;

-- @Q32 Patch priority list
-- @data Real incidents and CVEs, modelled asset details
-- @uses Weighted score, DENSE_RANK, CTE per fact to avoid fan-out
-- @question Which devices should be patched first?
-- @logic Vulnerabilities and incidents are summed in separate CTEs before joining. Joining both directly would multiply their rows. The score is a stated rule of thumb: criticality, exposure, ransomware-linked findings and confirmed incidents.
-- @finding The two top devices tie for different reasons: one for eight confirmed incidents, the other for its criticality and a ransomware-linked weakness. The score is a transparent rule of thumb, and a real team should agree the weights.
WITH vuln AS (
    SELECT asset_id, count(*) AS open_cves, count(*) FILTER (WHERE used_in_ransomware) AS ransomware_cves, max(p.snapshot_at::date - found_on) AS oldest_days
    FROM core.asset_vulnerabilities JOIN core.vulnerabilities USING (cve_id) CROSS JOIN stg.period p WHERE remediated_on IS NULL GROUP BY 1
), inc AS (SELECT asset_id, count(*) AS confirmed FROM rpt.v_incident WHERE is_confirmed AND asset_id IS NOT NULL GROUP BY 1), scored AS (
    SELECT a.asset_id, a.asset_type, a.platform, a.criticality, a.is_internet_facing, v.open_cves, v.ransomware_cves, v.oldest_days, coalesce(i.confirmed, 0) AS confirmed_incidents,
           (5 - a.criticality) * 10 + a.is_internet_facing::int * 20 + v.open_cves * 5 + v.ransomware_cves * 10 + LEAST(coalesce(i.confirmed, 0), 5) * 5 AS score
    FROM core.assets a JOIN vuln v USING (asset_id) LEFT JOIN inc i USING (asset_id))
SELECT DENSE_RANK() OVER (ORDER BY score DESC) AS priority, * FROM scored ORDER BY score DESC, oldest_days DESC, asset_id LIMIT 10;

-- @Q33 Patching speed by month found
-- @data Modelled
-- @uses Monthly cohort analysis, censoring, date_trunc
-- @question Is patching getting faster?
-- @logic Findings are grouped by the month they were found. Months that have not had the full 30 or 60 days are shown as NULL.
-- @finding Simulated result. About 58 to 60% of findings are fixed within 30 days with no change between months, because the simulation holds speed constant. The value here is the method: incomplete months stay blank.
SELECT to_char(date_trunc('month', found_on), 'YYYY-MM') AS found_month, count(*) AS findings,
       round(100.0 * count(*) FILTER (WHERE remediated_on - found_on <= 14) / count(*), 1) AS fixed_14d_pct,
       CASE WHEN bool_and(date '2024-06-16' - found_on >= 30) THEN round(100.0 * count(*) FILTER (WHERE remediated_on - found_on <= 30) / count(*), 1) END AS fixed_30d_pct,
       CASE WHEN bool_and(date '2024-06-16' - found_on >= 60) THEN round(100.0 * count(*) FILTER (WHERE remediated_on - found_on <= 60) / count(*), 1) END AS fixed_60d_pct
FROM core.asset_vulnerabilities WHERE found_on >= '2023-12-01' AND found_on < '2024-06-01'
GROUP BY date_trunc('month', found_on) ORDER BY 1;

-- @Q34 Incident rate by department
-- @data Real incidents, modelled departments
-- @uses Rate per 100 assets, index against the overall average, LEFT JOIN
-- @question Which departments have more incidents than their size explains?
-- @logic Totals mainly reflect department size, so incidents are divided by assets. The index compares each department with the overall rate (100).
-- @finding Do not act on this result. Departments were assigned at random, so differences come from which department happened to receive a noisy device. It shows how one device can distort a rate.
WITH dept AS (
    SELECT d.department_name, count(DISTINCT a.asset_id) AS assets, count(v.incident_id) AS incidents
    FROM core.departments d JOIN core.assets a USING (department_id) LEFT JOIN rpt.v_incident v USING (asset_id) GROUP BY 1)
SELECT department_name, assets, incidents, round(100.0 * incidents / assets) AS per_100_assets,
       round(100.0 * (1.0 * incidents / assets) / (SUM(incidents) OVER () / SUM(assets) OVER ())) AS index_vs_average
FROM dept ORDER BY index_vs_average DESC;
