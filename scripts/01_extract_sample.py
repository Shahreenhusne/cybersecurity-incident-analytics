"""
Step 1: turn the 3.5 GB of source files into a small, reproducible extract.

Inputs  (data/source/)  GUIDE_Train.csv, GUIDE_Test.csv, enterprise-attack.json, kev.csv
Outputs (data/extract/) guide_evidence.csv.gz, attack_techniques.csv, kev.csv, extract_summary.json

Whole clients are selected, never single incidents, so each client's history
stays complete. Selection is by a hash of the client ID, so every run picks the
same clients.
"""
import csv
import json
import shutil
from pathlib import Path

import duckdb

ROOT = Path(__file__).resolve().parents[1]
SRC, OUT = ROOT / "data/source", ROOT / "data/extract"
WINDOW_START, SNAPSHOT = "2024-06-03", "2024-06-17"      # two full Monday-Sunday weeks
MIN_INC, MAX_INC, MIN_DAYS, MIN_DEVICE_SHARE = 200, 2000, 12, 0.10
TARGET_INCIDENTS = 40_000
NO_DEVICE = "153085"                                     # GUIDE filler for "no device name"

COLUMNS = """OrgId, IncidentId, AlertId, "Timestamp", DetectorId, AlertTitle, Category,
 MitreTechniques, IncidentGrade, ActionGrouped, EntityType, EvidenceRole, DeviceName,
 Sha256, IpAddress, Url, ThreatFamily, OSFamily, SuspicionLevel, LastVerdict, CountryCode"""
# Fingerprint of the full 45-column source row. Two rows can look the same in the
# columns kept here but differ in others (for example the account), so exact
# duplicates must be judged on the whole row.


def extract_guide() -> dict:
    con = duckdb.connect()
    con.execute(f"SET memory_limit='5GB'; SET temp_directory='{(SRC / 'tmp').as_posix()}'")
    con.execute(f"""
        CREATE TABLE g AS
        SELECT 'train' AS source_file, {COLUMNS}, hash(s) AS source_row_hash
        FROM (SELECT t AS s, t.* FROM read_csv('{(SRC / "GUIDE_Train.csv").as_posix()}', all_varchar=true, header=true) t)
        UNION ALL
        SELECT 'test', {COLUMNS}, hash(s)
        FROM (SELECT t AS s, t.* FROM read_csv('{(SRC / "GUIDE_Test.csv").as_posix()}', all_varchar=true, header=true) t)""")
    con.execute(f"""
        CREATE TABLE client AS
        WITH inc AS (
            SELECT OrgId, IncidentId, min("Timestamp") AS t0,
                   bool_or(DeviceName <> '{NO_DEVICE}') AS has_device
            FROM g GROUP BY ALL)
        SELECT OrgId, count(*) AS incidents, avg(has_device::int) AS device_share
        FROM inc
        WHERE t0 >= '{WINDOW_START}' AND t0 < '{SNAPSHOT}'
        GROUP BY OrgId
        HAVING count(*) BETWEEN {MIN_INC} AND {MAX_INC}
           AND count(DISTINCT substr(t0, 1, 10)) >= {MIN_DAYS}
           AND avg(has_device::int) >= {MIN_DEVICE_SHARE}""")
    con.execute(f"""
        CREATE TABLE chosen AS
        SELECT * FROM (
            SELECT *, sum(incidents) OVER (ORDER BY md5('larkfield' || OrgId)
                      ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING) AS before_me
            FROM client)
        WHERE coalesce(before_me, 0) < {TARGET_INCIDENTS}""")
    con.execute(f"""
        COPY (SELECT g.* FROM g JOIN chosen USING (OrgId)
              ORDER BY OrgId::int, IncidentId::bigint, "Timestamp", AlertId::bigint,
                       EntityType, EvidenceRole, DeviceName, Sha256, IpAddress, Url)
        TO '{(OUT / "guide_evidence.csv.gz").as_posix()}' (HEADER, COMPRESSION gzip)""")
    one = lambda q: con.execute(q).fetchone()
    rows, orgs, incidents = one("SELECT count(*), count(DISTINCT OrgId), count(DISTINCT (OrgId, IncidentId)) FROM g")
    s_rows, s_orgs, s_inc = one("""SELECT count(*), count(DISTINCT OrgId), count(DISTINCT (OrgId, IncidentId))
                                   FROM g JOIN chosen USING (OrgId)""")
    return {"source_rows": rows, "source_clients": orgs, "source_incidents": incidents,
            "eligible_clients": one("SELECT count(*) FROM client")[0],
            "extract_rows": s_rows, "extract_clients": s_orgs, "extract_incidents": s_inc}


def extract_attack() -> int:
    objects = json.loads((SRC / "enterprise-attack.json").read_text(encoding="utf-8"))["objects"]
    rows = {}
    for o in objects:
        if o["type"] != "attack-pattern":
            continue
        tid = next((r["external_id"] for r in o.get("external_references", [])
                    if r.get("source_name") == "mitre-attack"), None)
        if not tid:
            continue
        current = not (o.get("revoked") or o.get("x_mitre_deprecated"))
        phases = [p["phase_name"] for p in o.get("kill_chain_phases", [])]
        row = [tid, o["name"], tid.split(".")[0] if "." in tid else "", phases[0] if phases else "not stated", current]
        if tid not in rows or current:                   # a current entry wins over a revoked one
            rows[tid] = row
    with open(OUT / "attack_techniques.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["technique_id", "technique_name", "parent_technique_id", "primary_tactic", "is_current"])
        w.writerows(rows[k] for k in sorted(rows))
    return len(rows)


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    summary = extract_guide()
    summary["attack_techniques"] = extract_attack()
    with open(SRC / "kev.csv", encoding="utf-8-sig", newline="") as fi, \
         open(OUT / "kev.csv", "w", newline="", encoding="utf-8") as fo:
        keep = ["cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded", "dueDate",
                "knownRansomwareCampaignUse"]
        w = csv.DictWriter(fo, keep, extrasaction="ignore")
        w.writeheader()
        summary["kev_rows"] = 0
        for r in csv.DictReader(fi):
            w.writerow(r)
            summary["kev_rows"] += 1
    shutil.rmtree(SRC / "tmp", ignore_errors=True)
    (OUT / "extract_summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))
