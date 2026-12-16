#!/usr/bin/env python3
"""Generate the bundled MA-L name table from an IEEE oui.csv snapshot."""

import argparse
import csv
import re
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="IEEE oui.csv")
    parser.add_argument("output", type=Path, help="destination TSV")
    args = parser.parse_args()

    names = {}
    with args.source.open(encoding="utf-8-sig", newline="") as source:
        for row in csv.DictReader(source):
            prefix = row["Assignment"].upper()
            if row["Registry"] != "MA-L" or not re.fullmatch(r"[0-9A-F]{6}", prefix):
                continue
            if int(prefix[:2], 16) & 3:
                continue  # Multicast and locally administered MACs are not looked up.
            name = " ".join(row["Organization Name"].split())
            if name:
                names.setdefault(prefix, set()).add(name)

    if not names:
        parser.error("input contains no usable MA-L assignments")
    args.output.write_text(
        "".join(f"{prefix}\t{' / '.join(sorted(names[prefix]))}\n" for prefix in sorted(names)),
        encoding="utf-8",
        newline="\n",
    )
    print(f"Wrote {len(names)} prefixes to {args.output}")


if __name__ == "__main__":
    main()
