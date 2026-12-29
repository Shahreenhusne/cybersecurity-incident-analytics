"""
Step 2: simulate the parts of a SOC that no public dataset contains.

Input   data/model/in_incidents.csv, in_assets.csv (real, cleaned), data/extract/kev.csv
Output  data/model/*.csv  (all MODELLED)

Main idea: real incidents arrive at their real times and wait in one queue.
Analysts on shift take the ticket whose acknowledgement deadline is nearest.
Delays therefore come from real peaks in demand, not from a random number.

The triage grade is used only for how long the work takes, never for severity,
because a SOC sets severity before it knows the outcome. Fixed seed: every run
gives the same result.
"""
import csv
import heapq
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import numpy as np
import pandas as pd
from faker import Faker

ROOT = Path(__file__).resolve().parents[1]
M = ROOT / "data/model"
SEED = 20240603
rng = np.random.default_rng(SEED)
T0 = datetime(2024, 6, 3, tzinfo=timezone.utc)
SNAP = 14 * 86400                       # snapshot, in seconds after T0
SEVERITIES = ["Low", "Medium", "High", "Critical"]

# ack / contain / resolve targets in minutes
SLA = {
    ("Gold", "Critical"): (15, 120, 480),     ("Silver", "Critical"): (30, 240, 720),   ("Bronze", "Critical"): (60, 360, 1440),
    ("Gold", "High"): (30, 240, 1440),        ("Silver", "High"): (60, 480, 2160),      ("Bronze", "High"): (120, 720, 2880),
    ("Gold", "Medium"): (120, 720, 2880),     ("Silver", "Medium"): (240, 1440, 4320),  ("Bronze", "Medium"): (480, 2160, 5760),
    ("Gold", "Low"): (240, 1440, 5760),       ("Silver", "Low"): (480, 2880, 7200),     ("Bronze", "Low"): (720, 4320, 10080),
}
BASE_LEVEL = {"Ransomware": 4,
              "LateralMovement": 3, "PrivilegeEscalation": 3, "CredentialStealing": 3, "Impact": 3,
              "Exploit": 3, "WebExploit": 3, "Weaponization": 3,
              "SuspiciousActivity": 1, "Discovery": 1, "UnwantedSoftware": 1}   # everything else is 2


def iso(sec):
    return "" if sec is None else (T0 + timedelta(seconds=int(sec))).strftime("%Y-%m-%dT%H:%M:%SZ")


def lognorm(median, sigma):
    return float(median * np.exp(rng.normal(0, sigma)))


def write(name, header, rows):
    with open(M / name, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)


def severity(category, alerts, has_device):
    """Real category sets the level, more alerts raise it, no affected device lowers it."""
    level = BASE_LEVEL.get(category, 2)
    if alerts >= 10:
        level += 2
    elif alerts >= 3:
        level += 1
    elif level == 2 and alerts == 1 and not has_device:
        level = 1
    return SEVERITIES[min(level, 4) - 1]


# ---------------------------------------------------------------- clients
inc = pd.read_csv(M / "in_incidents.csv")
orgs = inc.groupby("source_org_id").size().sort_values(ascending=False)
tier = {}
for rank, org in enumerate(orgs.index):          # larger clients buy better cover more often
    p = [.40, .35, .25] if rank < len(orgs) / 3 else [.12, .38, .50]
    tier[org] = str(rng.choice(["Gold", "Silver", "Bronze"], p=p))
write("organizations.csv", ["source_org_id", "organization_name", "service_tier"],
      [(o, f"Client {i:04d}", tier[o]) for i, o in enumerate(sorted(tier), 1)])
write("sla_policies.csv", ["service_tier", "severity", "ack_minutes", "contain_minutes", "resolve_minutes"],
      [(t, s, *v) for (t, s), v in SLA.items()])

# ---------------------------------------------------------------- analysts
fake = Faker("en_US")
Faker.seed(SEED)
analysts, used = [], set()


def hire(role, shift, manager):
    name = fake.name()
    while name in used or "." in name:
        name = fake.name()
    used.add(name)
    code = f"SOC-{len(analysts) + 1:03d}"
    first_off = 5 if rng.random() < .45 else int(rng.integers(0, 7))     # two days off in a row
    analysts.append(dict(code=code, name=name, role=role, shift=shift, manager=manager,
                         off={first_off, (first_off + 1) % 7}, pace=float(np.exp(rng.normal(0, .18))),
                         free=0.0, load=0))
    return code


SHIFT_START = {"Night": 0, "Day": 8, "Evening": 16}                      # UTC
boss = hire("Manager", "Business", "")
for shift, n_lead, n_l3, n_l2, n_l1 in [("Night", 2, 4, 11, 20), ("Day", 3, 6, 16, 29), ("Evening", 3, 6, 17, 32)]:
    leads = [hire("Lead", shift, boss) for _ in range(n_lead)]
    for role, n in (("L3", n_l3), ("L2", n_l2), ("L1", n_l1)):
        for k in range(n):
            hire(role, shift, leads[k % n_lead])
write("analysts.csv", ["employee_code", "full_name", "role_tier", "shift", "manager_code"],
      [(a["code"], a["name"], a["role"], a["shift"], a["manager"]) for a in analysts])
crew = {(s, r): [a for a in analysts if a["shift"] == s and a["role"] == r]
        for s in SHIFT_START for r in ("L1", "L2", "L3")}


def shift_at(sec):
    return ("Night", "Day", "Evening")[int(sec % 86400 // 28800)]


def on_duty(sec, role):
    day = int(sec // 86400) % 7                                          # 3 June 2024 is a Monday
    return [a for a in crew[(shift_at(sec), role)] if day not in a["off"]]


# ---------------------------------------------------------------- incidents
to_sec = lambda s: ((pd.to_datetime(s, utc=True) - pd.Timestamp(T0)).dt.total_seconds()).astype(int)
inc["t"], inc["t_last"] = to_sec(inc.detected_at), to_sec(inc.last_alert_at)
inc["has_device"] = inc.device_name.notna()
inc["sev"] = [severity(c, a, d) for c, a, d in zip(inc.category, inc.alert_count, inc.has_device)]
inc["tier"] = inc.source_org_id.map(tier)
p_auto = np.where(inc.alert_count > 1, 0, inc.sev.map({"Low": .64, "Medium": .22, "High": 0, "Critical": 0}))
inc["auto"] = rng.random(len(inc)) < p_auto
rec = inc.to_dict("records")

READ_MINUTES = {"Critical": 6, "High": 13, "Medium": 32, "Low": 55}       # pick-up delay once an analyst is free
TRIAGE_MINUTES = 12.0
# Queue: one-minute steps, nearest acknowledgement deadline first
queue, nxt = [], 0
manual = [i for i, r in enumerate(rec) if not r["auto"]]
for minute in range(14 * 24 * 60):
    now = minute * 60
    while nxt < len(manual) and rec[manual[nxt]]["t"] <= now:
        i = manual[nxt]
        heapq.heappush(queue, (rec[i]["t"] + SLA[(rec[i]["tier"], rec[i]["sev"])][0] * 60, i))
        nxt += 1
    if not queue:
        continue
    free = [a for a in on_duty(now, "L1") if a["free"] <= now]
    rng.shuffle(free)
    while queue and free:
        _, i = heapq.heappop(queue)
        a, r = free.pop(), rec[i]
        r["ack"] = max(now, r["t"]) + int(lognorm(READ_MINUTES[r["sev"]], .75) * 60)
        r["triage_by"] = a["code"]
        a["free"] = now + lognorm(TRIAGE_MINUTES, .45) * a["pace"] * 60
        owner = a
        if r["sev"] in ("High", "Critical"):
            team = on_duty(now, "L3" if r["sev"] == "Critical" else "L2") or crew[(shift_at(now), "L2")]
            owner = min(team, key=lambda x: (x["load"], x["code"]))
        owner["load"] += 1
        r["owner"] = owner

WORK_HOURS = {"Critical": 3.4, "High": 12.0, "Medium": 25.0, "Low": 38.0}
GRADE = {"True Positive": 1.20, "Benign Positive": .85, "False Positive": .60}
TIER = {"Gold": .85, "Silver": 1.0, "Bronze": 1.1}
DWELL_HOURS = {"InitialAccess": 1.5, "Exfiltration": 9, "CommandAndControl": 6, "LateralMovement": 11, "Persistence": 14}
out, hist, events, planted = [], [], [], []

for r in rec:
    key = (r["source_org_id"], r["source_incident_id"])
    t, grade = r["t"], r["triage_grade"]
    occurred = None if rng.random() < .12 else t - int(lognorm(DWELL_HOURS.get(r["category"], 3.5), 1.1) * 3600)
    path, ev = [("New", t, "")], []
    ack = contained = None
    if r["auto"]:
        ev.append(("Playbook Run", t + int(rng.integers(5, 40)), "", "", ""))
        done = max(t + int(lognorm(6, .6) * 60) + 45, r["t_last"])
        path += [("Resolved", done, ""), ("Closed", done + 60, "")]
    elif "ack" in r:
        ack, who, first = r["ack"], r["owner"], r["triage_by"]
        path.append(("Acknowledged", ack, first))
        ev.append(("Analyst Assigned", ack, first, "", first))
        start = ack + int(rng.integers(2, 15)) * 60
        if who["code"] != first:
            ev.append(("Escalated", start, first, "L1", who["role"]))
            ev.append(("Analyst Assigned", start + 30, first, first, who["code"]))
            start += 120
        path.append(("Investigating", start, who["code"]))
        slow = (1.12 if shift_at(ack) == "Night" else 1) * (1.2 if int(ack // 86400) % 7 >= 5 else 1)
        work = lognorm(WORK_HOURS[r["sev"]], .62) * 3600 * GRADE.get(grade, 1) * TIER[r["tier"]] * who["pace"] * slow
        end = max(start + 600 + int(work), r["t_last"] + int(rng.integers(10, 90)) * 60)
        span = end - start
        ev.append(("Evidence Reviewed", start + int(span * .15), who["code"], "", ""))
        if rng.random() < .17:                                          # waiting for the client
            p0 = start + int(span * .20)
            wait = int(lognorm(6, .7) * 3600)
            path += [("Pending", p0, who["code"]), ("Investigating", p0 + wait, who["code"])]
            end += wait
            span = end - (p0 + wait)
            start = p0 + wait
        if grade == "True Positive" and r["sev"] != "Low":
            contained = start + int(span * rng.uniform(.22, .55))
            path.append(("Contained", contained, who["code"]))
            ev += [("Containment Action", contained, who["code"], "", ""),
                   ("Eradication Action", contained + int((end - contained) * .4), who["code"], "", ""),
                   ("Recovery Action", contained + int((end - contained) * .8), who["code"], "", "")]
            if r["sev"] in ("High", "Critical"):
                ev.append(("Client Notified", contained + 300, who["code"], "", ""))
        path.append(("Resolved", end, who["code"]))
        if rng.random() < (.055 if grade == "True Positive" else .02):   # fix did not hold
            back = end + int(rng.uniform(3, 40) * 3600)
            again = back + int(rng.uniform(.3, 1.5) * 3600)
            end = again + int(lognorm(WORK_HOURS[r["sev"]] * .5, .5) * 3600)
            path += [("Reopened", back, who["code"]), ("Investigating", again, who["code"]), ("Resolved", end, who["code"])]
        path.append(("Closed", end + int(rng.uniform(24, 60) * 3600), who["code"]))

    # Freeze the world at the snapshot
    path = [p for p in path if p[1] < SNAP]
    ev = [e for e in ev if e[1] < SNAP]
    status = path[-1][0]
    last = lambda s: next((p[1] for p in reversed(path) if p[0] == s), None)
    resolved = last("Resolved") if status in ("Resolved", "Closed") else None
    closed = last("Closed") if status == "Closed" else None
    ack = ack if ack is not None and ack < SNAP else None
    contained = contained if contained is not None and contained < SNAP else None
    owner = r["owner"]["code"] if ack is not None else ""
    prev = ""
    for n, (s, at, by) in enumerate(path, 1):
        hist.append((*key, n, prev, s, iso(at), by))
        prev = s
    events += [(*key, e[0], iso(e[1]), *e[2:]) for e in ev]
    row = [*key, r["sev"], "Automated" if r["auto"] else "Analyst", owner, status,
           iso(occurred), iso(ack), iso(contained), iso(resolved), iso(closed)]
    # Plant about 1% workflow errors, and write down exactly where they are
    u = rng.random()
    if closed is not None and u < .017:
        if u < .008:
            row[5], kind = "Investigating", "Status differs from history"
        elif u < .013:
            row[9], kind = iso(t - int(rng.integers(600, 90000))), "Resolved before detected"
        else:
            row[9], kind = "", "Closed without a resolved time"
        planted.append((*key, kind))
    out.append(row)

write("incidents.csv", ["source_org_id", "source_incident_id", "severity", "handling_mode", "analyst_code",
                        "current_status", "occurred_at", "acknowledged_at", "contained_at", "resolved_at", "closed_at"], out)
write("status_history.csv", ["source_org_id", "source_incident_id", "sequence_no", "from_status", "to_status",
                             "changed_at", "changed_by"], hist)
write("events.csv", ["source_org_id", "source_incident_id", "event_type", "event_at", "analyst_code",
                     "old_value", "new_value"], events)
write("planted_errors.csv", ["source_org_id", "source_incident_id", "error_type"], planted)

# ---------------------------------------------------------------- assets
DEPTS = [("Finance", 1, .09), ("IT Operations", 1, .14), ("Executive Office", 1, .02), ("Legal and Compliance", 1, .04),
         ("Human Resources", 2, .06), ("Research and Development", 1, .11), ("Sales", 2, .16), ("Customer Support", 2, .13),
         ("Marketing", 3, .07), ("Operations", 2, .12), ("Procurement", 3, .03), ("Facilities", 3, .03)]
write("departments.csv", ["department_name", "risk_tier"], [d[:2] for d in DEPTS])
TYPES = {"Laptop": .38, "Workstation": .35, "Server": .17, "Database": .04, "Cloud Workload": .04, "Network Device": .02}
CLIENT = {"Windows": .85, "macOS": .12, "Linux": .03}
PLATFORM = {"Laptop": CLIENT, "Workstation": CLIENT, "Server": {"Windows": .60, "Linux": .30, "VMware": .10},
            "Database": {"Windows": .5, "Linux": .5}, "Cloud Workload": {"Linux": .7, "Windows": .3},
            "Network Device": {"Cisco": .6, "Fortinet": .4}}
CRIT = {"Laptop": [.02, .13, .50, .35], "Workstation": [.03, .15, .50, .32], "Server": [.28, .42, .24, .06],
        "Database": [.50, .35, .12, .03], "Cloud Workload": [.25, .40, .27, .08], "Network Device": [.40, .40, .15, .05]}
EXPOSED = {"Server": .22, "Cloud Workload": .45, "Network Device": .60}
pick = lambda d: str(rng.choice(list(d), p=list(d.values())))

kev = pd.read_csv(ROOT / "data/extract/kev.csv", parse_dates=["dateAdded"])
kev = kev[kev.dateAdded < "2024-06-17"]
ms, prod = kev.vendorProject.eq("Microsoft"), kev["product"].str
MATCH = {"Windows": ms & prod.contains(r"^(?:Windows|Win32k|Office|Internet Explorer)"),
         "macOS": kev.vendorProject.eq("Apple") & prod.contains("macOS|Multiple Products"),
         "Linux": kev.vendorProject.isin(["Linux", "Red Hat", "Sudo", "Apache"]),
         "VMware": kev.vendorProject.str.contains("VMware"), "Cisco": kev.vendorProject.eq("Cisco"),
         "Fortinet": kev.vendorProject.eq("Fortinet")}
pool = {}
for name, mask in MATCH.items():
    k = kev[mask]
    age = (pd.Timestamp("2024-06-16") - k.dateAdded).dt.days.to_numpy()
    w = np.exp(-age / 365)                                               # recent weaknesses are more common
    pool[name] = (k.cveID.to_numpy(), k.dateAdded.dt.date.to_numpy(), w / w.sum())

asset_rows, vuln_rows = [], []
last_day, first_scan = date(2024, 6, 16), date(2023, 6, 1)
for a in pd.read_csv(M / "in_assets.csv").itertuples():
    kind = pick(TYPES)
    platform = pick(PLATFORM[kind])
    crit = int(rng.choice([1, 2, 3, 4], p=CRIT[kind]))
    exposed = bool(rng.random() < EXPOSED.get(kind, .01))
    dept = DEPTS[int(rng.choice(len(DEPTS), p=[d[2] for d in DEPTS]))][0]
    asset_rows.append((a.source_org_id, a.device_name, dept, kind, platform, crit, exposed))
    ids, added, w = pool[platform]
    n = min(int(rng.poisson(1.7)), len(ids))
    for j in rng.choice(len(ids), n, replace=False, p=w):
        earliest = max(added[j], first_scan)
        found = earliest + timedelta(days=int(rng.integers(0, (last_day - earliest).days + 1)))
        days = lognorm(24, .9) * (.7 if exposed else 1) * {1: .75, 2: .9, 3: 1.1, 4: 1.4}[crit]
        fixed = found + timedelta(days=int(days))
        vuln_rows.append((a.source_org_id, a.device_name, ids[j], found, fixed if fixed <= last_day else ""))
write("assets.csv", ["source_org_id", "device_name", "department_name", "asset_type", "platform",
                     "criticality", "is_internet_facing"], asset_rows)
write("asset_vulnerabilities.csv", ["source_org_id", "device_name", "cve_id", "found_on", "remediated_on"], vuln_rows)
print(f"incidents {len(out)}, history {len(hist)}, events {len(events)}, planted {len(planted)}, "
      f"assets {len(asset_rows)}, findings {len(vuln_rows)}, still waiting in queue {len(queue)}")
