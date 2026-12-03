#!/usr/bin/env python3
import argparse
from pathlib import Path
import tomllib


parser = argparse.ArgumentParser()
parser.add_argument("pins", type=Path)
parser.add_argument("field", choices=("fallback_repository", "fallback_revision"))
args = parser.parse_args()

pins = tomllib.loads(args.pins.read_text(encoding="utf-8"))
fallback = pins.get("musl_native", {}).get(args.field)
if not isinstance(fallback, str) or not fallback:
    parser.error(f"musl_native.{args.field} must be a non-empty string")
print(fallback)
