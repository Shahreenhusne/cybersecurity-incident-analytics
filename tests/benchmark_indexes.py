"""
Measures each index: median execution time of 9 runs without it and with it.
Prints a Markdown table. Usage: python tests/benchmark_indexes.py
Leaves the indexes of sql/07_indexes.sql in place at the end.
"""
import json
import os
import statistics
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("PGDATABASE", "soc_analytics")


def psql(text):
    return subprocess.run(["psql", "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1"], input=text,
                          capture_output=True, text=True, check=True).stdout


def nodes(plan):
    yield plan
    for p in plan.get("Plans", []):
        yield from nodes(p)


def measure(query, runs=9):
    times, plan = [], None
    for _ in range(runs):
        plan = json.loads(psql(f"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) {query}"))[0]
        times.append(plan["Execution Time"])
    top = plan["Plan"]
    used = {n["Index Name"] for n in nodes(top) if "Index Name" in n}
    return statistics.median(times), top["Shared Hit Blocks"] + top["Shared Read Blocks"], used


TP = "triage_grade = 'True Positive' AND asset_id IS NOT NULL"
CASES = [
    ("ix_evidence_alert", "Evidence of one incident (drill-through page)",
     "SELECT e.* FROM core.alert_evidence e JOIN core.incident_alerts a USING (incident_alert_id) WHERE a.incident_id = 20000"),
    ("ix_evidence_intel", "Every sighting of one indicator",
     "SELECT count(*) FROM core.alert_evidence WHERE intel_id = 5000"),
    ("ix_events_incident", "Handling steps of one incident",
     "SELECT * FROM core.incident_events WHERE incident_id = 20000 ORDER BY event_at"),
    ("ix_alerts_detector", "All alerts of one rare detector",
     "SELECT count(*) FROM core.incident_alerts WHERE detector_id = 544"),
    ("ix_incidents_org_time", "One client, one day",
     "SELECT count(*) FROM core.security_incidents WHERE organization_id = 9 AND detected_at >= '2024-06-11Z' AND detected_at < '2024-06-12Z'"),
    ("ix_incidents_open", "Open high severity work list",
     "SELECT incident_id FROM core.security_incidents WHERE resolved_at IS NULL AND severity = 'High' ORDER BY detected_at"),
    ("ix_incidents_recurrence", "Recurrence check for all confirmed incidents",
     f"""SELECT count(*) FROM (SELECT * FROM core.security_incidents WHERE {TP}) w WHERE EXISTS (
         SELECT 1 FROM core.security_incidents p WHERE p.{TP.replace('AND asset_id', 'AND p.asset_id')} AND p.asset_id = w.asset_id AND p.category_id = w.category_id
         AND p.detected_at BETWEEN w.detected_at - interval '7 days' AND w.detected_at - interval '1 day')"""),
]
REJECTED = ("ix_test_severity", "All low severity incidents (60% of the table)",
            "SELECT avg(resolved_at - detected_at) FROM core.security_incidents WHERE severity = 'Low'",
            "CREATE INDEX ix_test_severity ON core.security_incidents (severity)")
EXISTS3 = " ".join(f"WHEN EXISTS (SELECT 1 FROM core.incident_alerts a JOIN core.alert_evidence e USING (incident_alert_id) "
                   f"WHERE a.incident_id = i.incident_id AND e.last_verdict = '{v}') THEN {n}"
                   for n, v in enumerate(("Malicious", "Suspicious", "NoThreatsFound"), 1))
SLOW = f"SELECT verdict, count(*) FROM (SELECT CASE {EXISTS3} ELSE 4 END AS verdict FROM core.security_incidents i) x GROUP BY 1"
FAST = """SELECT coalesce(verdict, 4), count(*) FROM core.security_incidents i LEFT JOIN (
    SELECT a.incident_id, min(CASE e.last_verdict WHEN 'Malicious' THEN 1 WHEN 'Suspicious' THEN 2 WHEN 'NoThreatsFound' THEN 3 END) AS verdict
    FROM core.incident_alerts a JOIN core.alert_evidence e USING (incident_alert_id) GROUP BY 1) v USING (incident_id) GROUP BY 1"""

names = [c[0] for c in CASES]
psql("DROP INDEX IF EXISTS " + ", ".join(f"core.{n}" for n in names) + ";\nVACUUM (ANALYZE) core.security_incidents, core.incident_alerts, core.alert_evidence, core.incident_events;")
before = {n: measure(q) for n, _, q in CASES}
r_before = measure(REJECTED[2])
psql((ROOT / "sql/07_indexes.sql").read_text())
print("| Index | Task | Before (ms) | After (ms) | Faster | Pages read before / after | Used? |\n|---|---|---|---|---|---|---|")
for n, task, q in CASES:
    (t0, b0, _), (t1, b1, used) = before[n], measure(q)
    print(f"| {n} | {task} | {t0:.2f} | {t1:.2f} | {t0 / t1:.0f}x | {b0:,} / {b1:,} | {'Yes' if n in used else 'No'} |")
psql(REJECTED[3] + "; ANALYZE;")
t1, b1, used = measure(REJECTED[2])
psql("DROP INDEX core.ix_test_severity;")
print(f"| (rejected) severity | {REJECTED[1]} | {r_before[0]:.2f} | {t1:.2f} | {r_before[0] / t1:.1f}x | {r_before[1]:,} / {b1:,} | {'Yes' if 'ix_test_severity' in used else 'No'} |")
same = sorted(psql(SLOW).split()) == sorted(psql(FAST).split())
a, b = measure(SLOW, 5), measure(FAST, 5)
print(f"\nrewrite: three EXISTS {a[0]:.0f} ms, {a[1]:,} pages; one aggregate {b[0]:.0f} ms, {b[1]:,} pages; same result: {same}")
print(psql("SELECT 'index size: ' || pg_size_pretty(sum(pg_relation_size(indexrelid))) FROM pg_stat_user_indexes WHERE indexrelname LIKE 'ix\\_%'").strip())
