# deepdetect: Machine Learning-Based Network Intrusion Detection System

deepdetect is an experimental network intrusion detection platform, developed as a
computer engineering graduation project. Built with Python, FastAPI and React, it
extracts statistical features from network traffic and uses a Random Forest classifier
to label each flow as normal or as one of seven attack types.

**Evaluation:** the classifier reached 99.7% accuracy and 0.847 macro F1 on a stratified
random holdout of CICIDS2017. In an independent test on three IoT-23 captures, **it
classified every flow as normal and detected none of the malicious traffic**. This is a
serious generalisation problem, so deepdetect is meant for research and education, not
for protecting a network.

[Features](#features) · [Architecture](#architecture) · [Getting started](#getting-started) ·
[Screenshots](#screenshots) · [Results](#results) · [Limitations](#limitations) ·
[Development](#development)

![Dashboard](docs/dashboard.png)

## Features

- **Flow analysis** with a SHAP explanation of each prediction
- **PCAP upload** (experimental): extracts flows from a capture and classifies them
- **Alerts** for high-scoring detections, pushed live over WebSocket
- **Accounts** with analyst and admin roles, and an audit log

## Architecture

```mermaid
flowchart TD
    UI["React dashboard"] -->|"REST, JWT login"| API["FastAPI backend"]
    API --> ONE["Single-flow analysis"]
    API --> UP["PCAP upload"]
    UP --> EX["Scapy flow extraction"]
    ONE --> RF["Random Forest classifier"]
    EX --> RF
    RF -->|"single-flow analysis only"| SHAP["SHAP explanation"]
    RF -->|"every classified flow"| DB[("SQLite: events, alerts, users, audit log")]
    RF -->|"attack with score of at least 0.85"| AL["Alert"]
    AL --> DB
    API -.->|"WebSocket: live updates"| UI
```

## Getting started

### Clone the repository

```bash
git clone https://github.com/tutkunbatu/deepdetect.git
cd deepdetect
```

Tested with Python 3.14 and Node.js 24. A trained model is included.

### 1. Backend

```bash
python -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
cp .env.example .env             # then fill in both secrets
uvicorn api.main:app --port 8000
```

### 2. Create the first admin

Use the `FIRST_ADMIN_SECRET` from your `.env`. This works only while no users
exist; after that, admins create accounts through the same endpoint with their
login token. Replace the example password with your own.

```bash
curl -X POST http://localhost:8000/auth/register \
  -H "X-Setup-Secret: YOUR_SETUP_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"username": "admin", "password": "at-least-10-characters"}'
```

On Windows PowerShell:

```powershell
Invoke-RestMethod -Method Post http://localhost:8000/auth/register `
  -Headers @{ "X-Setup-Secret" = "YOUR_SETUP_SECRET" } -ContentType "application/json" `
  -Body '{"username": "admin", "password": "at-least-10-characters"}'
```

### 3. Frontend

```bash
cd web
npm ci
npm run dev                      # http://localhost:5173
```

Set `VITE_API_URL` in `web/.env.local` if the API is not at `http://localhost:8000`.
The API documentation is at `http://localhost:8000/docs`.

## Screenshots

All screenshots, including the dashboard above, show generated sample traffic, not
real attacks. See [Results](#results) for measured performance.

**Flow analysis:** the prediction and the features that influenced it

![Flow analysis with a SHAP explanation](docs/analyze.png)

**PCAP upload:** extracted flows with their classifications, and a count of flows that
could not be classified

![PCAP upload results](docs/upload.png)

**Alerts:** high-scoring detections waiting for review

![Alert list](docs/alerts.png)

## Results

### On CICIDS2017

Trained on 80% of the dataset and tested on all 565,550 rows of the remaining 20%.

| Class | Precision | Recall | F1 | Raises an alert | Test rows |
|---|---|---|---|---|---|
| Normal | 0.998 | 0.998 | 0.998 | - | 454,241 |
| DoS | 0.989 | 0.994 | 0.991 | 98.2% | 50,342 |
| Port Scan | 0.993 | 0.999 | 0.996 | 99.3% | 31,761 |
| DDoS | 1.000 | 0.999 | 1.000 | 99.9% | 25,605 |
| Brute Force | 0.994 | 0.995 | 0.994 | 99.1% | 2,767 |
| Web Attack | 0.496 | 0.158 | 0.240 | 8.5% | 436 |
| Botnet | 0.592 | 0.678 | 0.632 | 37.1% | 391 |
| Infiltration | 1.000 | 0.857 | 0.923 | 0% | 7 |

**Being classified as an attack and raising an alert are different things.** An alert
also needs a model score of at least 0.85. The score is not a calibrated probability,
and the threshold was not tuned.

- **Accuracy is 99.7%, but always answering "Normal" would score 80.3%.** Macro F1,
  which weighs all classes equally, is 0.847.
- 99.2% of attacks are classified as some attack type. Of every 10,000 normal flows,
  23 are wrongly classified as attacks and 10 raise a false alert.
- Performance varies widely between attack types. Rare attacks are detected less
  reliably and seldom raise an alert.
- Every missed web attack was classified as normal traffic.
- The test set has only seven Infiltration rows, so that score is unreliable.

### On independent traffic

The finished model was run end to end on three labelled
[IoT-23](https://www.stratosphereips.org/datasets-iot23) captures, each used in full:

- `CTU-Honeypot-Capture-4-1`: a benign device
- `CTU-IoT-Malware-Capture-8-1` and `CTU-IoT-Malware-Capture-34-1`: infected devices

| Traffic | Labelled connections | Connections covered by classified flows | Classified flows | Classified as attack |
|---|---|---|---|---|
| Benign | 4,556 | 3,925 | 4,007 | 0 |
| Botnet command and control | 14,928 | 14,926 | 7,290 | **0** |
| DDoS | 14,394 | 14,188 | 5 | **0** |
| Port scan | 122 | 19 | 3 | **0** |

**The model detected none of the malicious traffic.** The absence of false positives is
uninformative, because every classified flow was predicted to be normal.

- The attacks look different from those in CICIDS2017: one-way floods of up to 20,000
  packets, and repeated connection attempts, many of them unanswered.
- There are far fewer independent decisions than labelled connections. The DDoS
  traffic amounts to 5 long flows, and
  nearly all botnet flows in one capture are the same failed connection attempt.
- Brute force, HTTP DoS and web attacks were not part of this test.
- After the first run, a review found two flow rules in the extractor that differed
  from CICFlowMeter. They were corrected and the test was repeated with the same model.
  It added 58 benign flows and changed no conclusion.

### Model selection

Compared on a validation split, never on the test set (40 trees each):

| Setup | Macro F1 | Normal flows wrongly classified, per 10k |
|---|---|---|
| **Mild class weights (chosen)** | **0.817** | **22** |
| Fully balanced class weights | 0.791 | 103 |
| No class weights | 0.789 | 18 |
| No weights, without destination port | 0.751 | 140 |
| Destination port alone | 0.363 | 1,345 |

Balanced weights find 91% of web attacks instead of 19%, but only 1 in 8 web attack
predictions is then correct. Destination port alone catches 98% of attacks, at the cost of many
false positives, so port and attack label are strongly associated in this dataset.

Full numbers, including the confusion matrix, are in
[`model/artifacts/`](model/artifacts).

## Lessons from the data

An earlier version reported 99.5% accuracy and still missed attacks in real
captures. Investigating why turned up these problems, now fixed and tested:

- **Corrupted labels.** A character encoding problem in the Web Attack labels caused
  2,180 attack rows to be silently counted as normal. Known labels are now normalised,
  and unknown ones stop training.
- **Inconsistent TCP flag features.** The CICFlowMeter version behind the dataset
  counted flags only on the first packet of each flow, a
  [documented bug](https://intrusion-detection.distrinet-research.be/WTMC2021/extended_doc.html).
  Six flag features were removed so that training data and PCAP extraction agree.
- **Training and extraction disagreed.** For example, the dataset counts each
  flow's first packet length twice. The extractor now follows the dataset's
  definitions, checked by [hand-calculated tests](tests/test_extractor.py). It has not
  been compared with the original CICIDS2017 captures.

## Limitations

- Each flow is judged alone, so attacks visible only across many flows, such as
  SYN floods, can be missed.
- Single-packet and zero-duration flows never occur in the training data. They are
  reported as "not classified" rather than normal.
- Only IPv4 TCP and UDP are supported.
- The train/test split is random, so related flows can appear on both sides. This
  makes the CICIDS2017 results optimistic.
- CICIDS2017 comes from one lab network in 2017 and has known labelling and
  feature errors.
- Login throttling is held in memory, and the app has no HTTPS of its own. Put it
  behind a reverse proxy before exposing it to a network.

## Development

```bash
python -m pytest                 # tests use a temporary database and a tiny model
python -m model.experiments      # compare feature sets and class weights
python -m model.train            # retrain and evaluate
python -m model.evaluate_pcap NAME capture.pcap conn.log.labeled
```

### Dataset

Training needs [CICIDS2017](https://www.unb.ca/cic/datasets/ids-2017.html). Request
the "MachineLearningCSV" files, merge them into one CSV with a single header row,
and save it as `model/data/CICIDS2017.csv`. The dataset is not included here.

| Step | Rows |
|---|---|
| Original dataset | 2,830,743 |
| Removed: infinite or missing rates (zero-duration flows) | 2,867 |
| Removed: negative values | 115 |
| Removed: Heartbleed (too few to train or evaluate) | 11 |
| Used | 2,827,750 |
| Training / test split | 2,262,200 / 565,550 |

### Structure

```
api/                    FastAPI backend
  pcap_extractor.py     capture -> flow features
  dependencies.py       passwords, tokens, access control
  routers/              HTTP and WebSocket endpoints
  db/                   SQLAlchemy models and queries
model/                  training, evaluation, inference, SHAP
  artifacts/            trained model and measured results
web/                    React frontend
tests/                  backend, extractor and model tests
infra/                  Dockerfiles
```

## References

- Sharafaldin et al., *Toward Generating a New Intrusion Detection Dataset and
  Intrusion Traffic Characterization*, ICISSP 2018 (CICIDS2017)
- Engelen et al., *Troubleshooting an Intrusion Detection Dataset: the CICIDS2017
  Case Study*, WTMC 2021
- Garcia et al., *IoT-23: A labeled dataset with malicious and benign IoT network
  traffic*, 2020

## Author and license

Created by Batu Ada Tutkun. Released under the [MIT License](LICENSE). The CICIDS2017
and IoT-23 datasets are not included and have their own terms.
