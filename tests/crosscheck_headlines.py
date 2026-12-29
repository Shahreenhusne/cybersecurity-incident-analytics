"""
Recalculates headline figures in pandas straight from the extract and the model
files, without using the database, and compares them with the SQL results.
Run after scripts/run_pipeline.py:  python tests/crosscheck_headlines.py
"""
import os
import re
import subprocess
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("PGDATABASE", "soc_analytics")
os.environ["PGOPTIONS"] = "-c timezone=UTC"


def sql(qid):
    for f in sorted((ROOT / "sql/analysis").glob("*.sql")):
        m = re.search(rf"-- @{qid} .*?(?=\n-- @Q|\Z)", f.read_text(encoding="utf-8"), re.S)
        if m:
            out = subprocess.run(["psql", "-X", "-q", "-A", "-t", "-F", "|", "-v", "ON_ERROR_STOP=1"],
                                 input=m.group(0), capture_output=True, text=True, check=True).stdout
            return [r.split("|") for r in out.strip().splitlines()]
    raise KeyError(qid)


e = pd.read_csv(ROOT / "data/extract/guide_evidence.csv.gz", dtype=str)
e = e.drop_duplicates("source_row_hash")
e["ts"] = pd.to_datetime(e.Timestamp, utc=True)
start, mid, snap = (pd.Timestamp(d, tz="UTC") for d in ("2024-06-03", "2024-06-10", "2024-06-17"))
key = ["OrgId", "IncidentId"]
first = e.groupby(key).ts.transform("min")
e = e[(first >= start) & (first < snap) & (e.ts < snap)].copy()
e["row"] = range(len(e))
alerts = e.drop_duplicates(key + ["AlertId"]).copy()
alerts["aid"] = alerts.AlertId.astype(int)
alerts = alerts.sort_values(["ts", "aid"])
inc = alerts.groupby(key).agg(t=("ts", "min"), grade=("IncidentGrade", "first"), cat=("Category", "first")).reset_index()
dev = e[e.DeviceName != "153085"].copy()
dev["impacted"] = dev.EvidenceRole.eq("Impacted")
dev = dev.sort_values(["ts", "impacted", "row"], ascending=[True, False, True]).drop_duplicates(key)
inc = inc.merge(dev[key + ["DeviceName"]], on=key, how="left")
inc["week"] = (inc.t >= mid).astype(int) + 1
inc["tp"], inc["fp"] = inc.grade.eq("TruePositive"), inc.grade.eq("FalsePositive")
results = []


def compare(name, mine, theirs):
    ok = all(abs(float(a) - float(b)) < 0.051 for a, b in zip(mine, theirs, strict=True))
    results.append(ok)
    print("MATCH" if ok else "DIFFERS", name, "pandas:", [float(x) for x in mine], "sql:", [float(x) for x in theirs])


# Q01 daily volume
compare("Q01 daily volume", inc.groupby(inc.t.dt.date).size().tolist(), [r[2] for r in sql("Q01")])
# Q04 clients needed for 50% of confirmed incidents
c = inc[inc.tp].groupby("OrgId").size().sort_values(ascending=False)
compare("Q04 clients for half of confirmed", [int((c.cumsum().shift(fill_value=0) < c.sum() / 2).sum())], [sql("Q04")[1][1]])
# Q09 detector 0
da = alerts[key + ["DetectorId"]].drop_duplicates().merge(inc, on=key)
d0 = da[(da.DetectorId == "0") & da.grade.notna()]
compare("Q09 detector 0", [len(d0), d0.OrgId.nunique(), d0.fp.sum(), 100 * d0.fp.mean()], sql("Q09")[0][2:6])
# Q28 recurrence
tp = inc[inc.tp & inc.DeviceName.notna()].reset_index(drop=True)
asets = alerts.groupby(key).AlertId.agg(set)
rep = 0
for _, g in tp.groupby(["OrgId", "DeviceName", "cat"]):
    rows = g.to_dict("records")
    for w in rows:
        if w["week"] == 2 and any(pd.Timedelta("1D") <= w["t"] - p["t"] <= pd.Timedelta("7D")
                                  and not asets[(w["OrgId"], w["IncidentId"])] & asets[(p["OrgId"], p["IncidentId"])] for p in rows):
            rep += 1
n = int((tp.week == 2).sum())
compare("Q28 recurrence", [n, rep, 100 * rep / n], sql("Q28")[0][1:4])
# Q37 device rule
w1 = inc[(inc.week == 1) & inc.DeviceName.notna()].groupby(["OrgId", "DeviceName"]).agg(n=("grade", "count"), tp=("tp", "sum"))
rule = set(w1[(w1.n >= 10) & (w1.tp == 0)].index)
w2 = inc[inc.week == 2]
hit = pd.Series([k in rule for k in zip(w2.OrgId, w2.DeviceName)], index=w2.index)
compare("Q37 device rule", [len(rule), len(w2), hit.sum(), 100 * hit.mean(), (hit & w2.tp).sum(), w2.tp.sum()], sql("Q37")[0])
# Q38 detector and client rule
g1 = da[da.week == 1].groupby(["OrgId", "DetectorId"]).agg(n=("grade", "count"), tp=("tp", "sum"))
pairs = set(g1[(g1.n >= 20) & (g1.tp == 0)].index)
d2 = da[da.week == 2].copy()
d2["tuned"] = [k in pairs for k in zip(d2.OrgId, d2.DetectorId)]
gone = d2.groupby(key).agg(gone=("tuned", "all"), tp=("tp", "first"))
compare("Q38 detector and client rule", [len(pairs), len(gone), gone.gone.sum(), 100 * gone.gone.mean(), (gone.gone & gone.tp).sum()], sql("Q38")[0][:5])
# Q06 SLA, from the modelled history (not the summary columns that contain planted errors)
m = pd.read_csv(ROOT / "data/model/incidents.csv", dtype=str)
h = pd.read_csv(ROOT / "data/model/status_history.csv", dtype=str)
h["at"] = pd.to_datetime(h.changed_at, utc=True)
last = h.groupby(key2 := ["source_org_id", "source_incident_id"]).to_status.last()
res = h[h.to_status == "Resolved"].groupby(key2)["at"].max()
m = m.join(last, on=key2).join(res, on=key2).merge(inc, left_on=key2, right_on=key)
m = m.merge(pd.read_csv(ROOT / "data/model/organizations.csv", dtype=str), on="source_org_id")
m = m.merge(pd.read_csv(ROOT / "data/model/sla_policies.csv"), on=["service_tier", "severity"])
done = m.to_status.isin(["Resolved", "Closed"])
due = m.t + pd.to_timedelta(m.resolve_minutes, unit="min")
met, late = done & (m["at"] <= due), (done & (m["at"] > due)) | (~done & (snap > due))
an = m.handling_mode.eq("Analyst")
compare("Q06 analyst SLA", [(late & an).sum(), 100 * (met & an).sum() / ((met | late) & an).sum()], sql("Q06")[-1][3:5])
compare("Q20 closing backlog", [(~done).sum()], [sql("Q20")[-1][5]])
sys.exit(0 if all(results) else "Some figures differ")
