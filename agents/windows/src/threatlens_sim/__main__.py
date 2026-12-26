"""CLI entry point for `python -m threatlens_sim`."""

import argparse
from collections.abc import Sequence
from pathlib import Path

from threatlens_sim.generator import SCENARIOS, write_scenario_files


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="threatlens_sim",
        description="Generate deterministic ThreatLens JSONL scenarios and separate labels.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    gen = sub.add_parser("generate", help="Generate scenario JSONL and *.labels.jsonl files.")
    gen.add_argument(
        "--scenario",
        choices=[*SCENARIOS, "all"],
        default="all",
        help="Scenario to generate (default: all).",
    )
    gen.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed (default: 42).")
    gen.add_argument(
        "--out",
        type=Path,
        required=True,
        help="Output directory for *.jsonl and *.labels.jsonl.",
    )
    args = parser.parse_args(argv)

    targets = SCENARIOS if args.scenario == "all" else (args.scenario,)
    for name in targets:
        ev_path, lbl_path = write_scenario_files(name, seed=args.seed, out_dir=args.out)
        print(f"Wrote {ev_path} and {lbl_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
