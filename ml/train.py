"""Run with the backend environment and PYTHONPATH pointing to backend."""

import argparse
from pathlib import Path

from app.core.db import get_sessionmaker
from app.modules.detection.training import train_model


def main() -> None:
    parser = argparse.ArgumentParser(prog="train-model")
    parser.add_argument("--synthetic", action="store_true", help="Use only simulator windows")
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    with get_sessionmaker().begin() as db:
        model = train_model(db, args.directory, synthetic=args.synthetic, seed=args.seed)
    print(
        model.version,
        model.state,
        "samples",
        model.metrics["samples"],
        "excluded",
        model.metrics["excluded"],
    )


if __name__ == "__main__":
    main()
