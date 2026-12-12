
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ..errors import DeploymentEngineError
from .orchestrator import IntelligenceOrchestrator


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="deployer-intelligence",
        description="Deployment Engine — Project Intelligence",
    )
    parser.add_argument("project_id")
    parser.add_argument(
        "--workspace",
        type=Path,
        default=Path("./workspace"),
    )
    parser.add_argument(
        "--no-ai",
        action="store_true",
        help="Disable optional AI analysis",
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()

    try:
        engine = IntelligenceOrchestrator(
            workspace=args.workspace,
            enable_ai=not args.no_ai,
        )
        report = engine.analyze(args.project_id)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0

    except (DeploymentEngineError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
