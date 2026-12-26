# SCAPE: Structural Context-Aware Probabilistic Engine

**SCAPE is an event-driven AWS security detector that analyzes CloudTrail API activity using contextual behavioral consistency (`C0`–`C5`) and generates anomaly alerts (`ALLOW` / `ALERT`).**

It is designed to run continuously as a deployed AWS Lambda service—no local terminal or background Python process is required during normal operation.

![Python](https://img.shields.io/badge/Python-3.12-3776AB)
![AWS](https://img.shields.io/badge/AWS-Lambda%20%7C%20EventBridge%20%7C%20SQS-FF9900)
![Tests](https://img.shields.io/badge/Tests-Pytest-0A9EDC)

---

## Architecture

```mermaid
flowchart LR
  API["AWS API Activity"] --> CT["CloudTrail"]
  CT --> EB["EventBridge Rule"]
  EB --> SQS["SQS Queue (+ DLQ)"]
  SQS --> L["SCAPE Detector Lambda (src/scape_detector.py)"]
  S3["S3 Production Model"] --> L
  L --> NORM["event_normalizer.py"]
  NORM --> ENG["SCAPEEngine (C0-C5 -> Phi -> ALLOW / ALERT)"]
  ENG --> DDB["DynamoDB (Sessions / Whitelist)"]
  ENG --> SNS["SNS Security Alerts"]
  ENG --> CW["CloudWatch Dashboard & Alarms"]
```

---

## Behavioral Consistency Dimensions (`C0`–`C5`)

- **`C0` (Session Context):** Validates session entry points against historical normal baselines.
- **`C1` (Transition Flow):** Evaluates action sequences (`A -> B`) using a Markov transition model.
- **`C2` (Resource Bound):** Checks whether API calls target expected resource ARNs/buckets.
- **`C3` (Contextual Rarity):** Flags unusual actions relative to normal activity baselines.
- **`C4` (Timing):** Detects abnormal inter-event timing variance.
- **`C5` (Data Flow):** *(Experimental)* Tracks transfer volume anomalies where `bytes_out` is available.

---

## Production vs. Research Layout

- **Production (`src/`):** `scape_detector.py`, `scape_engine.py`, `session_tracker.py`, `event_normalizer.py`, `scape_whitelist.py`, `multi_account.py`, `guarded_learning.py`, `tau_calibrator.py`, `static_analyzer.py`.
- **Infrastructure (`template.yaml`):** AWS SAM template defining CloudTrail, EventBridge, SQS + DLQ, Lambda, DynamoDB, SNS, CloudWatch dashboard, and error/DLQ alarms.
- **Research (`research/`, `pipeline/`, `evaluation/`):** Offline training, benchmarking, and experimental artifacts (`research/scripts/train_my_logs.py`, `research/scripts/evaluate_my_model.py`, `research/results/models/`).

> **Note on Enforcement:** The legacy `scape_enforcer.py` stub has been removed. SCAPE currently performs detection and alerting (`ALLOW` / `ALERT`) rather than synchronous API blocking.

---

## Quick Start (Local Development & Deployment)

```bash
git clone https://github.com/KunalxKumar/scape-serverless-security.git
cd scape-serverless-security

pip install -r requirements.txt
pytest
```

Deploy the AWS stack with AWS SAM:

```bash
sam build
sam deploy --guided
```
