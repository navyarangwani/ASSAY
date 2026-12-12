"""CLI entry point for ASSAYBench dataset generation, evaluation, comparison, and reporting."""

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
    gen.add_argument(
        "--scenario", choices=["clean", "small", "standard", "large"], default="standard"
    )
    gen.add_argument("--output-dir", type=Path, default=Path("assaybench/artifacts"))
    gen.add_argument("--labels-dir", type=Path, default=None)

    ev = sub.add_parser("evaluate")
    ev.add_argument("--labels", type=Path, required=True)
    ev.add_argument("--predictions", type=Path, required=True)

    cmp_p = sub.add_parser("compare")
    cmp_p.add_argument("--baseline", type=Path, required=True)
    cmp_p.add_argument("--candidate", type=Path, required=True)

    rep = sub.add_parser("report")
    rep.add_argument("--metrics", type=Path, required=True)

    args = parser.parse_args()
    if args.command == "generate":
        manifest = generate_dataset(
            GeneratorConfig(seed=args.seed, scenario=args.scenario),
            args.output_dir,
            labels_dir=args.labels_dir,
        )
        print(json.dumps(manifest, indent=2, sort_keys=True))
    elif args.command == "evaluate":
        gt = json.loads(args.labels.read_text(encoding="utf-8"))
        preds = json.loads(args.predictions.read_text(encoding="utf-8"))
        print(json.dumps(score_predictions(gt, preds), indent=2, sort_keys=True))
    elif args.command == "compare":
        base = json.loads(args.baseline.read_text(encoding="utf-8"))
        cand = json.loads(args.candidate.read_text(encoding="utf-8"))
        delta = {
            k: round(float(cand[k]) - float(base[k]), 6)
            for k in ("precision", "recall", "f1", "decision_coverage")
            if k in base and k in cand
        }
        print(
            json.dumps(
                {"baseline": base, "candidate": cand, "delta": delta}, indent=2, sort_keys=True
            )
        )
    elif args.command == "report":
        metrics = json.loads(args.metrics.read_text(encoding="utf-8"))
        print(json.dumps({"summary": metrics}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
