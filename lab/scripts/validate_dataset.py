#!/usr/bin/env python3

import csv
import sys
from pathlib import Path

EXPECTED_COLUMNS = [
    "timestamp",
    "agent_id",
    "event_id",
    "image",
    "parent_image",
    "command_line",
    "user",
    "destination_ip",
    "destination_port",
    "query_name",
    "target_filename",
    "label",
]

def main():
    if len(sys.argv) != 2:
        print("Usage: python validate_dataset.py <csv_file>")
        return 1

    path = Path(sys.argv[1])
    total = 0
    invalid = 0

    with path.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.reader(f, strict=True)
        header = next(reader, [])

        if header != EXPECTED_COLUMNS:
            print("ERROR: Invalid CSV header")
            return 1

        for row in reader:
            total += 1

            if (
                len(row) != len(EXPECTED_COLUMNS)
                or row[-1] != "baseline_unverified"
            ):
                invalid += 1

    print(f"Total events: {total}")
    print(f"Expected columns: {len(EXPECTED_COLUMNS)}")
    print(f"Invalid rows: {invalid}")
    print(f"Valid rows: {total - invalid}")

    if invalid == 0 and total > 0:
        print("Validation: PASSED")
        return 0

    print("Validation: FAILED")
    return 1

if __name__ == "__main__":
    sys.exit(main())