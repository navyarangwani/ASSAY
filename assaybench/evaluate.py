"""CLI entry point for ASSAYBench dataset generation and evaluation."""

import argparse
import json
from pathlib import Path

from assaybench.generators.p2p_generator import GeneratorConfig, generate_dataset
from assaybench.metrics.scoring import score_predictions


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m assaybench.evaluate")
    sub = parser.add_subparsers(dest="command", required=True)

    gen = sub.add_parser("generate")
    gen.add_argument("--seed", type=int, default=42)
    gen.add_argument("--scenario", choices=["clean", "small", "standard"], default="standard")
    gen.add_argument("--output-dir", type=Path, default=Path("assaybench/artifacts"))

    ev = sub.add_parser("evaluate")
    ev.add_argument("--labels", type=Path, required=True)
    ev.add_argument("--predictions", type=Path, required=True)

    args = parser.parse_args()
    if args.command == "generate":
        manifest = generate_dataset(
            GeneratorConfig(seed=args.seed, scenario=args.scenario), args.output_dir
        )
        print(json.dumps(manifest, indent=2))
    elif args.command == "evaluate":
        gt = json.loads(args.labels.read_text(encoding="utf-8"))
        preds = json.loads(args.predictions.read_text(encoding="utf-8"))
        print(json.dumps(score_predictions(gt, preds), indent=2))


if __name__ == "__main__":
    main()
