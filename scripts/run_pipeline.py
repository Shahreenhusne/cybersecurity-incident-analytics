"""
Rebuilds the whole database. Works on Windows, macOS and Linux.

    createdb soc_analytics
    pip install -r requirements.txt
    python scripts/run_pipeline.py                 # uses the extract in this repository

Connection settings come from the usual PostgreSQL variables (PGUSER, PGPASSWORD,
PGHOST, PGDATABASE). PGDATABASE defaults to soc_analytics.
To rebuild the extract itself from the original downloads, first put the source
files in data/source/ and run scripts/01_extract_sample.py.
"""
import gzip
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("PGDATABASE", "soc_analytics")
os.environ["PGCLIENTENCODING"] = "UTF8"


def sql(name):
    print(f"\n== {name}", flush=True)
    subprocess.run(["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-P", "pager=off", "-f", f"sql/{name}"], cwd=ROOT, check=True)


if __name__ == "__main__":
    start = time.time()
    (ROOT / "data/model").mkdir(parents=True, exist_ok=True)
    packed = ROOT / "data/extract/guide_evidence.csv.gz"
    with gzip.open(packed, "rb") as fi, open(packed.with_suffix(""), "wb") as fo:
        shutil.copyfileobj(fi, fo)
    try:
        for step in ("01_create_schema.sql", "02_load_raw.sql", "03_clean_real_data.sql"):
            sql(step)
        print("\n== 02_model_workflow.py", flush=True)
        subprocess.run([sys.executable, "scripts/02_model_workflow.py"], cwd=ROOT, check=True)
        for step in ("04_load_core.sql", "05_validate_load.sql", "06_reporting_view.sql", "07_indexes.sql", "08_star_schema.sql", "09_validate_star.sql"):
            sql(step)
    except subprocess.CalledProcessError as err:
        sys.exit(f"Pipeline stopped: {err}")
    finally:
        packed.with_suffix("").unlink(missing_ok=True)
    print(f"\nDone in {time.time() - start:.0f} seconds")
