# Recover-AnyMoney Python Engine (`engine/python/`)

Zero-dependency (Python 3 stdlib + `sqlite3`) deterministic 5-vector billing reconciliation engine.

## Quick Usage

```bash
cd engine/python

# Inspect live rate-card SQLite DB provenance
python3 -m recover_anymoney.cli rate-info

# Audit billing CSV files and compile a full Workpaper Pack
python3 -m recover_anymoney.cli audit \
  ../tests/datasets/01_aws_cur_compute_storage.csv \
  ../tests/datasets/06_saas_seats_okta_ramp.csv \
  --workpaper-dir /tmp/workpaper_demo
```

## Running Tests & Multi-MB Benchmarks

```bash
cd engine
PYTHONPATH=python python3 -m unittest discover -s tests -p "test_*.py" -v
PYTHONPATH=python python3 tests/run_benchmarks.py
```
