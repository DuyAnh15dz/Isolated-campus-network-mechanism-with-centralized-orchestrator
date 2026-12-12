#!/usr/bin/env python3
"""Verify a network-config snapshot against its manifest.json SHA-256 hashes."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify all device config files listed in manifest.json."
    )
    parser.add_argument(
        "snapshot",
        nargs="?",
        default=".",
        help="Snapshot directory containing manifest.json (default: current directory)",
    )
    args = parser.parse_args()

    root = Path(args.snapshot).expanduser().resolve()
    manifest_path = root / "manifest.json"
    if not manifest_path.is_file():
        print(f"ERROR: manifest not found: {manifest_path}", file=sys.stderr)
        return 2

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        devices = manifest["devices"]
        if not isinstance(devices, list):
            raise ValueError("manifest 'devices' field is not a list")
    except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        print(f"ERROR: invalid manifest: {exc}", file=sys.stderr)
        return 2

    failed = False
    for item in devices:
        try:
            filename = item["file"]
            expected = item["sha256"].lower()
            if Path(filename).name != filename:
                raise ValueError("unsafe filename in manifest")
        except (KeyError, TypeError, AttributeError, ValueError) as exc:
            print(f"FAIL  invalid manifest entry: {exc}")
            failed = True
            continue

        path = root / filename
        if not path.is_file():
            print(f"FAIL  {filename}  MISSING")
            failed = True
            continue

        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest == expected:
            print(f"OK    {filename}  {digest}")
        else:
            print(f"FAIL  {filename}  expected={expected} actual={digest}")
            failed = True

    if failed:
        print("RESULT: verification FAILED")
        return 1

    print(f"RESULT: all {len(devices)} file(s) match the manifest")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
