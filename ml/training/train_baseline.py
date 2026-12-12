"""
Reproducible ML Training & Evaluation CLI for Network-Flow Threat Classification.

Usage (with official CIC-IDS2017 / UNSW-NB15 CSV):
  python ml/training/train_baseline.py --dataset-csv path/to/CIC-IDS2017.csv --dataset-name CIC-IDS2017 --label-col Label --algorithm RandomForestClassifier

Usage (explicitly labelled synthetic laboratory benchmark):
  python ml/training/train_baseline.py --synthetic-benchmark --algorithm RandomForestClassifier
"""
import argparse
from pathlib import Path
import sys

ROOT_DIR = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT_DIR / "backend"))

import pandas as pd  # noqa: E402
from app.database.session import SessionLocal  # noqa: E402
from app.services.ml.ml_service import (  # noqa: E402
    generate_controlled_synthetic_flow_benchmark,
    train_and_evaluate_model,
)


def main() -> None:
    parser = argparse.ArgumentParser(description="Train and evaluate threat classification model.")
    parser.add_argument("--dataset-csv", type=str, help="Path to labelled CIC-IDS2017 / UNSW-NB15 CSV dataset.")
    parser.add_argument("--dataset-name", type=str, default="CIC-IDS2017")
    parser.add_argument("--dataset-source", type=str, default="Canadian Institute for Cybersecurity")
    parser.add_argument("--dataset-version", type=str, default="2017")
    parser.add_argument("--label-col", type=str, default="Label")
    parser.add_argument("--algorithm", type=str, default="RandomForestClassifier", choices=["RandomForestClassifier", "GradientBoostingClassifier"])
    parser.add_argument("--synthetic-benchmark", action="store_true", help="Run explicit synthetic flow benchmark instead of external CSV.")
    args = parser.parse_args()

    if not args.synthetic_benchmark and not args.dataset_csv:
        parser.error("Provide --dataset-csv <path> or --synthetic-benchmark.")

    db = SessionLocal()
    try:
        if args.synthetic_benchmark:
            df = generate_controlled_synthetic_flow_benchmark(n_samples=1500, seed=42)
            mv = train_and_evaluate_model(
                db,
                df=df,
                label_column="Label",
                dataset_name="Controlled Synthetic Flow Benchmark",
                dataset_source="Local Synthetic Benchmark Generator (NOT CIC-IDS2017)",
                dataset_version="synthetic-bench-v1",
                label_definition="BENIGN_FLOW_SYNTHETIC, BRUTE_FORCE_FLOW_SYNTHETIC, EXFILTRATION_FLOW_SYNTHETIC",
                algorithm=args.algorithm,
            )
        else:
            csv_path = Path(args.dataset_csv).resolve()
            df = pd.read_csv(csv_path)
            mv = train_and_evaluate_model(
                db,
                df=df,
                label_column=args.label_col,
                dataset_name=args.dataset_name,
                dataset_source=args.dataset_source,
                dataset_version=args.dataset_version,
                label_definition=f"Column '{args.label_col}' from {args.dataset_name}",
                algorithm=args.algorithm,
            )
        ev = mv.evaluations[-1]
        print(f"Registered model {mv.version_id} ({mv.algorithm}) on {mv.dataset_name}")
        print(f"Accuracy={ev.accuracy:.4f}, Precision={ev.precision_macro:.4f}, Recall={ev.recall_macro:.4f}, F1={ev.f1_macro:.4f}, FPR={ev.false_positive_rate:.4f}")
    finally:
        db.close()


if __name__ == "__main__":
    main()
