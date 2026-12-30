#!/usr/bin/env python3
"""Summarize APFS_IO publication records from an instrumented NeoOS kernel."""

import argparse
import csv
import math
import re
import statistics
import sys

FIELDS = "xid end batches writes bytes crc_us flush1_us flush2_us polls".split()


def publications(log, minimum):
    for line in log:
        if "APFS_IO_LOST " in line:
            print("Warning, incomplete sample set. Run sync more often.", file=sys.stderr)
        _, marker, payload = line.partition("APFS_IO ")
        if marker:
            values = dict(re.findall(r"(\w+)=(\d+)", payload))
            if all(field in values for field in FIELDS) and int(values["bytes"]) >= minimum:
                yield {key: int(values[key]) for key in FIELDS}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=argparse.FileType("r", errors="replace"))
    parser.add_argument("--min-bytes", type=int, default=0, help="minimum WRITE payload per commit")
    parser.add_argument("--csv", action="store_true", help="emit individual publications")
    args = parser.parse_args()
    rows = list(publications(args.log, args.min_bytes))
    if not rows:
        parser.error("no matching publications (build with NEOOS_APFS_IO_STATS=1)")
    if args.csv:
        writer = csv.DictWriter(sys.stdout, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
        return

    print(f"{len(rows)} publications")
    print(f"{'metric':<14} {'P50':>10} {'P95':>10} {'sum':>14}")
    for field in FIELDS[2:]:
        values = sorted(row[field] for row in rows)
        p95 = values[math.ceil(0.95 * len(values)) - 1]
        print(f"{field:<14} {statistics.median(values):>10} {p95:>10} {sum(values):>14}")


if __name__ == "__main__":
    main()
