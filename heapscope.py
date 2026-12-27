#!/usr/bin/env python3
"""
HeapScope v1.1 - Heap observation and experiment tracker.

Interactive SQLite-backed tracker for recording heap observations during
debugging experiments, then listing, summarizing and exporting them.

Usage:
    python heapscope.py [record]
    python heapscope.py list [--run NAME]
    python heapscope.py summary [--run NAME]
    python heapscope.py export json [--run NAME] [--output FILE]
    python heapscope.py export csv  [--run NAME] [--output FILE]

Options:
    --db PATH       Database file (default: heapscope.db next to this script)
    --run NAME      Run/experiment name filter for list/summary/export
                    (free text, case-insensitive exact match)
    --output FILE   Export destination (default: heapscope_export.<fmt>)
"""
import argparse
import csv
import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

DB_FILE = Path(__file__).resolve().parent / "heapscope.db"

EVENT_TYPES = (
    "Snapshot",
    "Allocation",
    "SID",
    "Cleanup",
    "Crash",
    "Other",
)

FIELDS = [
    "id",
    "timestamp",
    "run",
    "event_type",
    "subsegment",
    "free_slots",
    "occupied_slots",
    "observed_slot",
    "reference",
    "notes",
]


def connect(db_path):
    db = sqlite3.connect(str(db_path))
    db.row_factory = sqlite3.Row

    db.execute("""
        CREATE TABLE IF NOT EXISTS observations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            run TEXT NOT NULL,
            event_type TEXT NOT NULL,
            subsegment TEXT,
            free_slots INTEGER,
            occupied_slots INTEGER,
            observed_slot TEXT,
            reference TEXT,
            notes TEXT
        )
    """)

    db.commit()
    return db


def _fmt(value):
    """Display helper: show a placeholder for NULL values."""
    return "-" if value is None else value


def _plural(count):
    return "event" if count == 1 else "events"


def _prompt_int(prompt):
    value = input(prompt).strip()
    if not value:
        return None
    try:
        result = int(value)
        if result < 0:
            raise ValueError
        return result
    except ValueError:
        raise ValueError(f"Expected a non-negative integer, got {value!r}.")


def record(db):
    print("\n--- New observation ---")

    run = input("Experiment / run name: ").strip()
    if not run:
        print("Experiment name cannot be empty.")
        return

    print("\nEvent types:")
    for i, event in enumerate(EVENT_TYPES, 1):
        print(f"  {i}. {event}")

    raw_choice = input("Event type [1-{}]: ".format(len(EVENT_TYPES))).strip()
    try:
        choice = int(raw_choice)
    except ValueError:
        print("Invalid event type.")
        return
    if not 1 <= choice <= len(EVENT_TYPES):
        print(f"Invalid event type (choose 1-{len(EVENT_TYPES)}).")
        return
    event_type = EVENT_TYPES[choice - 1]

    # Subsegment, observed slot and reference are free-form labels/addresses.
    # Use hex addresses, slot numbers or names as appropriate for the run.
    subsegment = input("Subsegment ID (free text, optional): ").strip()

    try:
        free_slots = _prompt_int("Free slots (optional integer): ")
        occupied_slots = _prompt_int("Occupied slots (optional integer): ")
    except ValueError as exc:
        print(exc)
        return

    observed_slot = input("Observed slot (free text, optional): ").strip()
    reference = input("Crash address/reference (free text, optional): ").strip()
    notes = input("Notes (free text, optional): ").strip()

    timestamp = datetime.now(timezone.utc).isoformat()

    db.execute("""
        INSERT INTO observations (
            timestamp, run, event_type, subsegment,
            free_slots, occupied_slots, observed_slot,
            reference, notes
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        timestamp,
        run,
        event_type,
        subsegment,
        free_slots,
        occupied_slots,
        observed_slot,
        reference,
        notes,
    ))
    db.commit()
    print("\nObservation saved.")


def _where_run(run):
    if run:
        return " WHERE run = ? COLLATE NOCASE", (run,)
    return "", ()


def list_records(db, run=None):
    query = "SELECT * FROM observations"
    where, params = _where_run(run)
    query += where + " ORDER BY id DESC"
    rows = db.execute(query, params).fetchall()

    if not rows:
        print("No observations recorded.")
        return

    for row in rows:
        print("-" * 55)
        print(f"ID:          {row['id']}")
        print(f"Time:        {row['timestamp']}")
        print(f"Experiment:  {row['run']}")
        print(f"Event:       {row['event_type']}")
        print(f"Subsegment:  {_fmt(row['subsegment'])}")
        print(f"Free slots:  {_fmt(row['free_slots'])}")
        print(f"Occupied:    {_fmt(row['occupied_slots'])}")
        print(f"Slot:        {_fmt(row['observed_slot'])}")
        print(f"Reference:   {_fmt(row['reference'])}")
        print(f"Notes:       {_fmt(row['notes'])}")


def summary(db, run=None):
    where, params = _where_run(run)
    rows = db.execute("""
        SELECT run, event_type, COUNT(*) AS total
        FROM observations
    """ + where + """
        GROUP BY run, event_type
        ORDER BY run, event_type
    """, params).fetchall()

    print("\n--- Experiment summary ---")
    if not rows:
        print("No observations recorded.")
        return

    for row in rows:
        print(f"{row['run']:16} {row['event_type']:12} "
              f"{row['total']} {_plural(row['total'])}")

    print("\n--- Latest snapshots ---")
    snap_where = " WHERE event_type = 'Snapshot'"
    snap_params = ()
    if run:
        snap_where += " AND run = ? COLLATE NOCASE"
        snap_params = (run,)
    snapshots = db.execute("""
        SELECT * FROM observations
    """ + snap_where + " ORDER BY id DESC LIMIT 10", snap_params).fetchall()

    if not snapshots:
        print("No snapshots recorded.")
        return

    for row in snapshots:
        print(
            f"{row['run']} | "
            f"{_fmt(row['subsegment'])} | "
            f"free={_fmt(row['free_slots'])} | "
            f"occupied={_fmt(row['occupied_slots'])}"
        )


def export_data(db, fmt, run=None, output=None):
    where, params = _where_run(run)
    rows = db.execute(
        "SELECT * FROM observations" + where + " ORDER BY id", params
    ).fetchall()
    data = [dict(row) for row in rows]

    out = Path(output) if output else Path(f"heapscope_export.{fmt}")

    try:
        if fmt == "json":
            out.write_text(json.dumps(data, indent=2), encoding="utf-8")
        elif fmt == "csv":
            with out.open("w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=FIELDS, extrasaction="ignore")
                writer.writeheader()
                writer.writerows(data)
        else:
            print("Supported formats: json, csv")
            return 2
    except OSError as exc:
        print(f"Export failed: {exc}", file=sys.stderr)
        return 1

    print(f"Exported {len(data)} observation(s) to {out}")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="HeapScope observation and experiment tracker"
    )
    parser.add_argument(
        "--db",
        default=str(DB_FILE),
        help="Database file path (default: heapscope.db next to this script)",
    )
    parser.add_argument(
        "command",
        nargs="?",
        choices=["record", "list", "summary", "export"],
        default="record",
    )
    parser.add_argument(
        "format",
        nargs="?",
        choices=["json", "csv"],
    )
    parser.add_argument(
        "--run",
        help="Filter list/summary/export by run name (free text, exact match, case-insensitive)",
    )
    parser.add_argument(
        "--output",
        help="Export output path (used with 'export')",
    )
    args = parser.parse_args(argv)

    db_path = Path(args.db).expanduser()
    try:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        db = connect(db_path)
    except (OSError, sqlite3.Error) as exc:
        print(f"Database error: {exc}", file=sys.stderr)
        return 2

    try:
        if args.command == "record":
            record(db)
        elif args.command == "list":
            list_records(db, args.run)
        elif args.command == "summary":
            summary(db, args.run)
        elif args.command == "export":
            if not args.format:
                print("Specify json or csv.")
                return 2
            return export_data(db, args.format, args.run, args.output)
    finally:
        db.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
