"""
Reproducible CIC-IDS2017 Multi-File Training & Model Comparison CLI.

Reads all CSV files from MachineLearningCVE/ in chunks, deduplicates, performs
strict 60/20/20 stratified Train/Validation/Test splitting, compares Random Forest
vs Extra Trees on Validation Macro F1, evaluates the selected winner on the held-out
Test set, and saves versioned joblib artifacts + database evaluation records.

Usage:
  cd backend
  .\.venv\Scripts\python.exe ..\ml\training\train_cicids2017.py
"""
import argparse
from pathlib import Path
import sys

ROOT_DIR = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT_DIR / "backend"))

from app.database.session import SessionLocal  # noqa: E402
from app.models.entities import ModelEvaluation, ModelVersion  # noqa: E402
from app.services.ml.ml_service import (  # noqa: E402
    list_cicids2017_files,
    load_cicids2017_chunked,
    train_and_compare_cicids_models,
)


def main() -> None:
    parser = argparse.ArgumentParser(description="Train and compare CIC-IDS2017 threat classifiers.")
    parser.add_argument("--max-per-class", type=int, default=15000, help="Per-class cap for balanced training (0 = no cap).")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    files = list_cicids2017_files()
    if not files:
        print("ERROR: No CIC-IDS2017 CSV files found in MachineLearningCVE/.", file=sys.stderr)
        sys.exit(1)

    csv_paths = [Path(f["path"]) for f in files]
    cap = args.max_per_class if args.max_per_class > 0 else None

    print(f"Loading {len(csv_paths)} CIC-IDS2017 CSV file(s) in chunks (max_per_class={cap})...")
    X, y, prep_info = load_cicids2017_chunked(csv_paths, chunksize=50_000, max_per_class=cap, random_state=args.seed)
    print(f"Raw rows read: {prep_info['raw_rows_read']:,} | Duplicates removed: {prep_info['duplicates_removed']:,} | Selected rows: {len(X):,}")

    db = SessionLocal()
    try:
        res = train_and_compare_cicids_models(
            db,
            X=X,
            y_raw=y,
            prep_info=prep_info,
            dataset_name=f"CIC-IDS2017 Full Multi-File ({len(csv_paths)} CSVs)",
            dataset_source="Canadian Institute for Cybersecurity (University of New Brunswick) — MachineLearningCVE",
            dataset_version="CIC-IDS2017",
            algorithms=["RandomForestClassifier", "ExtraTreesClassifier"],
            random_state=args.seed,
        )
        print(f"Winner selected by Validation Macro F1: {res['selected_model']} ({res['selected_algorithm']})")
        for item in res["versions"]:
            mv = db.query(ModelVersion).filter_by(version_id=item["version_id"]).first()
            ev = db.query(ModelEvaluation).filter_by(model_version_id=mv.id).first()
            ex = ev.extra_metrics or {}
            vm = ex.get("validation_metrics", {})
            print(
                f"  - {mv.algorithm} ({mv.version_id}) active={mv.is_active}: "
                f"Val_F1={vm.get('f1_macro')} | Test_Acc={ev.accuracy} Test_Prec={ev.precision_macro} "
                f"Test_Rec={ev.recall_macro} Test_F1={ev.f1_macro} FPR={ev.false_positive_rate} "
                f"Train={ex.get('training_time_seconds')}s Infer={ex.get('inference_time_ms')}ms"
            )
    finally:
        db.close()


if __name__ == "__main__":
    main()
