"""Safe offline SQLite lifecycle CLI: status, integrity checks, backup, restore, and opt-in archival.

Usage examples (zero hardcoded local paths):
    python scripts/manage_db.py status --incident-db data/netsentinel_live_incidents.db --baseline-db data/netsentinel_live_baseline.db
    python scripts/manage_db.py verify --incident-db data/netsentinel_live_incidents.db --baseline-db data/netsentinel_live_baseline.db
    python scripts/manage_db.py backup --incident-db data/netsentinel_live_incidents.db --dest-dir backups/
    python scripts/manage_db.py restore --backup-file backups/incidents.db.bak --incident-db data/netsentinel_live_incidents.db
    python scripts/manage_db.py archive --incident-db data/netsentinel_live_incidents.db --days 30 --apply
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from detection.alert_store import SQLiteIncidentStore
from detection.local_baseline import LocalBaselineTracker


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="NetSentinel AI 2.0 safe SQLite lifecycle tool.")
    sub = parser.add_subparsers(dest="command", required=True)

    for name in ("status", "verify"):
        p = sub.add_parser(name, help=f"{name.title()} SQLite incident and baseline databases.")
        p.add_argument("--incident-db", default="data/netsentinel_live_incidents.db")
        p.add_argument("--baseline-db", default=None)

    p_bkp = sub.add_parser("backup", help="Create online SQLite backups of incident/baseline DBs.")
    p_bkp.add_argument("--incident-db", required=True)
    p_bkp.add_argument("--baseline-db", default=None)
    p_bkp.add_argument("--dest-dir", required=True)

    p_rst = sub.add_parser("restore", help="Verify backup integrity and restore into target incident DB.")
    p_rst.add_argument("--backup-file", required=True)
    p_rst.add_argument("--incident-db", required=True)

    p_arc = sub.add_parser("archive", help="Archive incidents older than N days (dry-run unless --apply).")
    p_arc.add_argument("--incident-db", required=True)
    p_arc.add_argument("--archive-dir", default=None)
    p_arc.add_argument("--days", type=float, required=True)
    p_arc.add_argument("--apply", action="store_true", help="Actually write JSONL archive and trim active rows.")

    args = parser.parse_args(argv)
    out: dict[str, Any] = {"command": args.command}

    if args.command == "status":
        store = SQLiteIncidentStore(args.incident_db, auto_archive_on_overflow=True)
        try:
            out["incident_db"] = store.get_db_metrics()
        finally:
            store.close()
        if args.baseline_db:
            bt = LocalBaselineTracker(db_path=args.baseline_db)
            try:
                out["baseline_db"] = bt.get_db_metrics()
            finally:
                bt.close()
        print(json.dumps(out, indent=2))
        return 0

    if args.command == "verify":
        store = SQLiteIncidentStore(args.incident_db, auto_archive_on_overflow=True)
        try:
            out["incident_db"] = store.verify_integrity()
        finally:
            store.close()
        ok = bool(out["incident_db"].get("ok"))
        if args.baseline_db:
            bt = LocalBaselineTracker(db_path=args.baseline_db)
            try:
                out["baseline_db"] = bt.verify_integrity()
            finally:
                bt.close()
            ok = ok and bool(out["baseline_db"].get("ok"))
        print(json.dumps(out, indent=2))
        return 0 if ok else 1

    if args.command == "backup":
        dest = Path(args.dest_dir)
        dest.mkdir(parents=True, exist_ok=True)
        store = SQLiteIncidentStore(args.incident_db, auto_archive_on_overflow=True)
        try:
            out["incident_backup"] = store.backup_database(dest / f"{Path(args.incident_db).name}.bak")
        finally:
            store.close()
        ok = bool(out["incident_backup"].get("ok"))
        if args.baseline_db:
            bt = LocalBaselineTracker(db_path=args.baseline_db)
            try:
                out["baseline_backup"] = bt.backup_database(dest / f"{Path(args.baseline_db).name}.bak")
            finally:
                bt.close()
            ok = ok and bool(out["baseline_backup"].get("ok"))
        print(json.dumps(out, indent=2))
        return 0 if ok else 1

    if args.command == "restore":
        res = SQLiteIncidentStore.restore_database(args.backup_file, args.incident_db)
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1

    if args.command == "archive":
        store = SQLiteIncidentStore(
            args.incident_db,
            archive_dir=args.archive_dir,
            auto_archive_on_overflow=True,
        )
        try:
            res = store.archive_incidents(
                older_than_days=args.days,
                archive_dir=args.archive_dir,
                dry_run=not bool(args.apply),
            )
        finally:
            store.close()
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
