"""
Runs every query in sql/analysis and writes docs/04_sql_analysis.md with the
live output, so the document can never show results the SQL does not give.
"""
import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("PGDATABASE", "soc_analytics")
os.environ["PGOPTIONS"] = "-c timezone=UTC"
TITLES = {"01": "Executive overview", "02": "Threat intelligence", "03": "Incident response",
          "04": "Assets and vulnerabilities", "05": "Investigation, quality and noise reduction"}


def table(sql):
    out = subprocess.run(["psql", "-X", "-q", "-A", "-F", "\t", "-P", "footer=off", "-v", "ON_ERROR_STOP=1"],
                         input=sql, capture_output=True, text=True, check=True).stdout.rstrip("\n").split("\n")
    rows = [r.split("\t") for r in out]
    numeric = [all(re.fullmatch(r"-?[\d.]*", r[i]) for r in rows[1:]) for i in range(len(rows[0]))]
    line = lambda r: "| " + " | ".join(r) + " |"
    return "\n".join([line(rows[0]), "|" + "|".join("---:" if n else "---" for n in numeric) + "|", *map(line, rows[1:])])


body, count = [], 0
for path in sorted((ROOT / "sql/analysis").glob("*.sql")):
    body.append(f"\n## {TITLES[path.name[:2]]}\n\nFile: `sql/analysis/{path.name}`\n")
    for block in re.findall(r"-- @Q\d+ .*?(?=\n-- @Q|\Z)", path.read_text(encoding="utf-8"), re.S):
        count += 1
        qid, title = re.match(r"-- @(Q\d+) (.*)", block).groups()
        tag = {k: v for k, v in re.findall(r"-- @(data|uses|question|logic|finding) (.*)", block)}
        code = "\n".join(l for l in block.split("\n") if not l.startswith("-- @")).strip()
        body.append(f"""### {qid}. {title}

**Business question:** {tag['question']}

**SQL logic:** {tag['logic']}

**Uses:** {tag['uses']}. **Data:** {tag['data']}.

{table(code)}

**What it means:** {tag['finding']}

<details><summary>Show the SQL</summary>

```sql
{code}
```

</details>
""")
intro = (ROOT / "docs/_sql_intro.md").read_text(encoding="utf-8")
(ROOT / "docs/04_sql_analysis.md").write_text(intro.rstrip() + "\n" + "\n".join(body), encoding="utf-8")
print(count, "queries written")
