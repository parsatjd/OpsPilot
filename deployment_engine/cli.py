from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .errors import DeploymentEngineError
from .manifest import ManifestManager
from .service import IntakeService
from .snapshot import SnapshotManager
from .models import IntakeLimits


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="deployer", description="Deployment Engine — Part A")
    subparsers = parser.add_subparsers(dest="command", required=True)

    receive = subparsers.add_parser("receive", help="Receive and snapshot a directory or ZIP")
    receive.add_argument("source", type=Path)
    receive.add_argument("--workspace", type=Path, default=Path("./workspace"))
    receive.add_argument("--max-files", type=int, default=20_000)
    receive.add_argument("--max-bytes", type=int, default=1_073_741_824)
    receive.add_argument("--max-file-bytes", type=int, default=268_435_456)

    inspect = subparsers.add_parser("inspect", help="Print a project's manifest")
    inspect.add_argument("project_id")
    inspect.add_argument("--workspace", type=Path, default=Path("./workspace"))

    verify = subparsers.add_parser("verify", help="Verify a snapshot against its hashes")
    verify.add_argument("project_id")
    verify.add_argument("--workspace", type=Path, default=Path("./workspace"))

    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        if args.command == "receive":
            limits = IntakeLimits(
                max_files=args.max_files,
                max_total_bytes=args.max_bytes,
                max_file_bytes=args.max_file_bytes,
            )
            result = IntakeService(args.workspace, limits).receive_project(args.source)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0

        if args.command == "inspect":
            data = ManifestManager(args.workspace).read(args.project_id)
            print(json.dumps(data, indent=2, ensure_ascii=False))
            return 0

        if args.command == "verify":
            manifest = ManifestManager(args.workspace).read(args.project_id)
            valid = SnapshotManager(args.workspace).verify(manifest["snapshot_id"])
            print(json.dumps({
                "project_id": args.project_id,
                "snapshot_id": manifest["snapshot_id"],
                "integrity_verified": valid,
            }, indent=2))
            return 0 if valid else 2

    except (DeploymentEngineError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
