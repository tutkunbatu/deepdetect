"""
deepdetect - Feature configuration

The single source of truth for the model's inputs. Training (model/train.py)
and PCAP extraction (api/pcap_extractor.py) must both follow these definitions.

TCP flag features are deliberately absent. The CICFlowMeter version that built
CICIDS2017 recorded them incorrectly (they never exceed 1, and SYN and forward
PSH are nearly always identical), so they cannot be reproduced from real traffic.
"""

FEATURE_COLS = [
    "flow_duration",
    "pkt_fwd",
    "pkt_bwd",
    "bytes_fwd",
    "bytes_bwd",
    "pkt_len_mean",
    "pkt_len_std",
    "pkt_len_max",
    "fwd_iat_mean",
    "bwd_iat_mean",
    "flow_bytes_per_sec",
    "flow_pkts_per_sec",
    "down_up_ratio",
    "dst_port",
]

FEATURE_DISPLAY_NAMES = {
    "flow_duration":       "Flow duration",
    "pkt_fwd":             "Fwd packets",
    "pkt_bwd":             "Bwd packets",
    "bytes_fwd":           "Fwd bytes",
    "bytes_bwd":           "Bwd bytes",
    "pkt_len_mean":        "Avg packet length",
    "pkt_len_std":         "Packet length variability",
    "pkt_len_max":         "Max packet length",
    "fwd_iat_mean":        "Fwd inter-arrival time",
    "bwd_iat_mean":        "Bwd inter-arrival time",
    "flow_bytes_per_sec":  "Bytes/sec",
    "flow_pkts_per_sec":   "Packets/sec",
    "down_up_ratio":       "Down/up ratio",
    "dst_port":            "Destination port",
}

# Minimum model score for a detected attack to raise an alert. The score is not a
# calibrated probability.
ALERT_THRESHOLD = 0.85

MODEL_ARTIFACT      = "artifacts/model.joblib"
ENCODER_ARTIFACT    = "artifacts/label_encoder.joblib"
METADATA_ARTIFACT   = "artifacts/model_metadata.json"
EVALUATION_ARTIFACT = "artifacts/evaluation.json"
EXPERIMENTS_ARTIFACT = "artifacts/experiments.json"
