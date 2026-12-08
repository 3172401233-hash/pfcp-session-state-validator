"""Command line interface for the offline PFCP state validator."""

import argparse
import json
import sys
from typing import Optional, Sequence

from .engine import analyze_scenario, load_scenario_file


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m pfcp_state",
        description=(
            "Validate supplied PFCP PDR/FAR/QER/association/reconnect state and "
            "plan offline recovery. This tool never connects to a core network."
        ),
    )
    parser.add_argument(
        "--input",
        "-i",
        default="-",
        help="Path to scenario JSON; use - to read JSON from stdin (default: stdin).",
    )
    parser.add_argument(
        "--output",
        "-o",
        default=None,
        help="Write JSON report to this path instead of stdout.",
    )
    parser.add_argument(
        "--compact",
        action="store_true",
        help="Emit compact JSON instead of indented JSON.",
    )
    parser.add_argument(
        "--simulate",
        action="store_true",
        help=(
            "Run the built-in deterministic acceptance simulation (partial response, "
            "duplicate session, node restart) and print its invariant report."
        ),
    )
    return parser


def load_input(path: str):
    if path == "-":
        return json.load(sys.stdin)
    return load_scenario_file(path)


def render_report(report: dict, compact: bool = False) -> str:
    if compact:
        return json.dumps(report, ensure_ascii=False, separators=(",", ":"), sort_keys=False)
    return json.dumps(report, ensure_ascii=False, indent=2, sort_keys=False) + "\n"


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.simulate:
            from .simulator import run_acceptance_simulation

            simulation_report = run_acceptance_simulation()
            rendered = render_report(simulation_report, compact=args.compact)
            if args.output:
                with open(args.output, "w", encoding="utf-8") as handle:
                    handle.write(rendered)
            else:
                sys.stdout.write(rendered)
            return 0 if simulation_report.get("all_invariants_passed") else 1
        scenario = load_input(args.input)
        report = analyze_scenario(scenario)
        rendered = render_report(report, compact=args.compact)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as handle:
                handle.write(rendered)
        else:
            sys.stdout.write(rendered)
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print("pfcp-state: error: {}".format(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
