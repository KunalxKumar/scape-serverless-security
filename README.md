# SCAPE: Structural Context-Aware Probabilistic Engine

Runtime anomaly detection and adaptive policy engine for **AWS Lambda** and **CloudTrail** telemetry, replacing static indicator matching with a six-dimension (`C0`–`C5`) structural consistency model.

![Python](https://img.shields.io/badge/Python-3-3776AB)
![Domain](https://img.shields.io/badge/Security-AWS%20Serverless%20%2F%20CloudTrail-FF9900)
![Tests](https://img.shields.io/badge/Tests-Pytest-0A9EDC)

---

## Architecture

```mermaid
flowchart LR
  RAW["Raw CloudTrail CSV / JSON Logs"] -->|"pipeline/preprocess.py"| EVENTS["Normalized Session Event Streams"]
  NORMAL["Normal Baseline Traffic (data/)"] -->|"pipeline/train.py / train_my_logs.py"| MODEL["Calibrated SCAPE C0-C5 Model (models/)"]
  EVENTS -->|"pipeline/test.py / evaluate_my_model.py"| ENGINE["SCAPE Engine (src/scape_engine.py)"]
  MODEL --> ENGINE
  ENGINE -->|"Per-event Φ Score & Violation Vector"| OUT["ALLOW / BLOCK + results/ Reports"]
```

---

## The C0–C5 Structural Consistency Model

SCAPE evaluates each AWS API event across six behavioral dimensions:

- **`C0` (Session Context):** Validates session entry points and origin patterns against historical normal baselines.
- **`C1` (Transition Flow):** Models action sequences as a Markov chain (`A -> B -> C`) to detect unexpected privilege-escalation transitions.
- **`C2` (Resource Bound):** Binds API actions to permitted resource ARNs (e.g., restricting S3 reads to authorized buckets).
- **`C3` (Global Rarity):** Flags historically rare API actions across the account that indicate reconnaissance or escalation.
- **`C4` (Timing):** Tracks execution latency and inter-event timing variance to flag abnormal stalls or bursts.
- **`C5` (Data Flow):** *(Experimental)* Monitors data-transfer volume anomalies to detect potential exfiltration.

---

## Evaluation Highlights

### Synthetic Adversarial Baseline Comparison
Evaluated on synthetically seeded normal and adversarial execution streams (Normal Set Precision/Recall report `0` via `zero_division=0` because there are zero expected positives and `0` false positives):

| Model | Attack Set Precision | Attack Set Recall | F1 Score |
| :--- | :---: | :---: | :---: |
| **Static IAM Baseline** | `1.000` | `0.500` | `0.667` |
| **SCAPE (`C0`–`C5`)** | `1.000` | **`0.975`** | **`0.987`** |

### Held-Out `flAWS.cloud` CloudTrail Benchmark
Validated against the **flAWS.cloud CloudTrail dataset** (`nobukim/aws-cloudtrails-dataset-from-flaws-cloud`) with the threshold `tau` fixed strictly on the synthetic training corpus prior to evaluation (zero tuning on flAWS data):

| Metric | Value |
| :--- | :--- |
| **Total Events** | `1,939,207` across `114` sessions and `334` unique AWS API actions |
| **Anomalies Detected** | `1,939,207` (`100.00%`, Φ = `0.00–0.10`) |
| **Throughput** | `91,796` events/sec |
| **Primary Violations** | `C0` (Session Context), `C3` (Global Rarity) |
| **Top Attack Action** | `RunInstances` (`68.2%` of anomalies) |

---

## Quick Start

```bash
git clone https://github.com/KunalxKumar/scape-serverless-security.git
cd scape-serverless-security

pip install -r requirements.txt
pytest
```

### Run the Pipeline

```bash
# Train a calibrated model on local CloudTrail logs (caps FPR at 1%)
python train_my_logs.py

# Evaluate an existing model
python evaluate_my_model.py

# Run the full flAWS pipeline
python pipeline/preprocess.py --stats-only
python pipeline/train.py --output models/flaws_engine.json
python pipeline/test.py --model models/flaws_engine.json
```

### Repository Layout

- `src/` — Core engine (`scape_engine.py`, `scape_detector.py`, `session_tracker.py`)
- `pipeline/` — Modular `flAWS` dataset preprocessing, training, and scoring scripts
- `deploy/` — AWS Lambda SAM template (`template.yaml`) and IAM policies
- `evaluation/` — Ablation studies and metric evaluation scripts
- `docs/` — Operational documentation (`docs/operations.md`)
- `tests/` — Automated pytest test suite
