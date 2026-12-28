"""Initialize and verify NetSentinel AI 2.0 local SQLite baseline and incident stores."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from detection.alert_store import SQLiteIncidentStore
from detection.local_baseline import LocalBaselineTracker


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Initialize and verify NetSentinel AI SQLite databases.")
    parser.add_argument("--baseline-db", default="data/netsentinel_live_baseline.db", help="Baseline DB path.")
    parser.add_argument("--incident-db", default="data/netsentinel_live_incidents.db", help="Incident DB path.")
    parser.add_argument("--archive-dir", default=None, help="Optional incident archive directory.")
    parser.add_argument("--min-warmup-flows", type=int, default=20, help="Warm-up flow minimum per device scope.")
    args = parser.parse_args(argv)

    bt = LocalBaselineTracker(db_path=args.baseline_db, min_warmup_flows=max(1, int(args.min_warmup_flows)))
    store = SQLiteIncidentStore(
        db_path=args.incident_db,
        archive_dir=args.archive_dir,
        auto_archive_on_overflow=True,
    )
    try:
        base_ok = bt.verify_integrity()
        inc_ok = store.verify_integrity()
        result = {
            "baseline_db": str(Path(args.baseline_db)),
            "baseline_integrity": base_ok,
            "incident_db": str(Path(args.incident_db)),
            "incident_integrity": inc_ok,
            "ok": bool(base_ok.get("ok")) and bool(inc_ok.get("ok")),
        }
        print(json.dumps(result, indent=2))
        return 0 if result["ok"] else 1
    finally:
        store.close()
        bt.close()


if __name__ == "__main__":
    raise SystemExit(main())
