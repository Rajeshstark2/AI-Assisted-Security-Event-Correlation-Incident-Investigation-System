# Dataset Preparation & Machine Learning Guide

## Dataset Provenance & Citation

This project trains its supervised network-flow threat classification models locally on the **CIC-IDS2017** dataset provided inside `MachineLearningCVE/`:

- **Dataset Name:** CIC-IDS2017 Intrusion Detection Evaluation Dataset
- **Authors / Source:** Iman Sharafaldin, Arash Habibi Lashkari, and Ali A. Ghorbani — Canadian Institute for Cybersecurity (CIC), University of New Brunswick
- **Citation:** Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A. (2018). *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization*. In Proceedings of the 4th International Conference on Information Systems Security and Privacy (ICISSP), pp. 108–116.
- **Official Source:** https://www.unb.ca/cic/datasets/ids-2017.html
- **Files Used (`MachineLearningCVE/`, 8 CSVs, 2,830,743 total raw rows):**
  1. `Monday-WorkingHours.pcap_ISCX.csv`
  2. `Tuesday-WorkingHours.pcap_ISCX.csv`
  3. `Wednesday-workingHours.pcap_ISCX.csv`
  4. `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv`
  5. `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv`
  6. `Friday-WorkingHours-Morning.pcap_ISCX.csv`
  7. `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`
  8. `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv`

> Respect all dataset licenses and terms of use. This system **never** silently substitutes synthetic data for the real dataset.

---

## Chunked Preprocessing & Anti-Leakage Methodology

1. **Chunked Multi-File Ingestion:** Reads each CSV in `chunksize=50_000` batches with `encoding="latin-1"` to stay memory-bounded over 2.83M rows.
2. **Column & Label Normalization:**
   - Strips leading/trailing whitespace from all 79 CSV headers.
   - Drops the duplicated CIC-IDS2017 column `' Fwd Header Length.1'` (`duplicate_of_fwd_header_length`).
   - Normalizes Latin-1/Windows-1252 `0x96` / replacement characters inside `Web Attack - Brute Force`, `Web Attack - XSS`, and `Web Attack - Sql Injection` labels.
3. **Stream Deduplication & Invalid Value Handling:**
   - Replaces `+/-inf` with `NaN` so numerical bounds are respected.
   - Computes per-row stream hashes across canonical features + label and removes exact duplicates prior to splitting (**308,381 duplicate rows removed** across all 8 CSVs).
4. **Leakage-Free Split & Feature Selection:**
   - Stratified **60% Train / 20% Validation / 20% Held-Out Test** split with `random_state=42`.
   - Verifies zero hash overlap (`train_test_overlap = 0`, `train_val_overlap = 0`).
   - Excludes zero-variance features fit **only on the training split** (e.g., `Bwd PSH Flags`, `Bwd URG Flags`, `Fwd Avg Bytes/Bulk`, `Fwd Avg Packets/Bulk`, `Fwd Avg Bulk Rate`, `Bwd Avg Bytes/Bulk`, `Bwd Avg Packets/Bulk`, `Bwd Avg Bulk Rate`, `CWE Flag Count`, `ECE Flag Count`, leaving **67 predictive numeric features**).
   - Excludes classes with insufficient unique support across 3-way stratified splits honestly inside `excluded_rare_classes` without fabricating synthetic samples.
   - Fits `SimpleImputer(strategy="median")` strictly inside the scikit-learn training pipeline on the training fold.
5. **Model Selection & Held-Out Evaluation:**
   - Compares **RandomForestClassifier** vs. **ExtraTreesClassifier** using `class_weight="balanced_subsample"`.
   - Selects the deployed active model strictly by **Validation Macro F1**.
   - Evaluates the winner and challenger once on the untouched Held-Out Test split and records Accuracy, Macro Precision, Macro Recall, Macro F1, Macro FPR, Confusion Matrix, One-vs-Rest ROC/PR Curves, Feature Importances, Training Time, and Inference Time.
6. **Generalization Boundary:** Models trained on CIC-IDS2017 network-flow statistics apply strictly to compatible numeric network-flow records and explicitly refuse predictions (`applicable: false`) on Linux/Windows authentication or process logs.

---

## Reproducible Training Commands

**CLI (All 8 CSVs in `MachineLearningCVE/`):**
```powershell
cd backend
.\.venv\Scripts\python.exe ..\ml\training\train_cicids2017.py --max-per-class 12000
```

**Verified Baseline Run Result (`max_per_class=12000`, 82,194 selected rows):**
- `RandomForestClassifier` (`ml-rando-436d2472`, active winner): Val Macro F1 `0.9164` | Held-Out Test Accuracy `0.988`, Macro Precision `0.9474`, Macro Recall `0.9165`, Held-Out Macro F1 `0.9264`, Macro FPR `0.0008`, Train Time `2.407s`, Inference `200.39ms`.
- `ExtraTreesClassifier` (`ml-extra-0823c9c9`, comparison): Val Macro F1 `0.8471` | Held-Out Test Accuracy `0.9794`, Macro Precision `0.8487`, Macro Recall `0.9266`, Held-Out Macro F1 `0.8598`, Macro FPR `0.0014`, Train Time `0.987s`, Inference `168.56ms`.

**UI Training & Live Flow Inference:**
Navigate to **ML Evaluation** (`/ml-evaluation`) to run **Train & Compare on All CIC-IDS2017 CSVs**, inspect side-by-side validation/test results, or test live predictions against real flow rows in the **Live Network-Flow Prediction** panel.
