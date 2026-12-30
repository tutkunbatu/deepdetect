"""
deepdetect - Independent end-to-end evaluation

    python -m model.evaluate_pcap NAME capture.pcap conn.log.labeled

Runs a capture through the same extractor and model as the API, and compares the
result with a Zeek conn.log carrying ground-truth labels (IoT-23 format). Results
are added to model/artifacts/external_evaluation.json under NAME.
"""

import argparse
import json
import os
import time
from collections import Counter, defaultdict

from api.pcap_extractor import extract_flows
from model.feature_config import ALERT_THRESHOLD
from model.infer import get_metadata, predict_batch
from model.train import _BASE, _write_json

OUTPUT = "artifacts/external_evaluation.json"
TIME_TOLERANCE_S = 1.0


def _key(proto, src, sport, dst, dport):
    return (proto.upper(), *sorted([(src, int(sport)), (dst, int(dport))]))


def read_zeek_log(path: str) -> dict[tuple, list[dict]]:
    connections = defaultdict(list)
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.startswith("#") or not line.strip():
                continue
            c = line.split()   # IoT-23 separates its label columns with spaces
            if c[6] not in ("tcp", "udp"):
                continue
            start = float(c[0])
            malicious = c[-2].lower() == "malicious"
            connections[_key(c[6], *c[2:6])].append({
                "start": start,
                "end": start + (0.0 if c[8] == "-" else float(c[8])),
                "truth": c[-1] if malicious else "Benign",
                "scored": False, "flagged": False,
            })
    return connections


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("name")
    parser.add_argument("pcap")
    parser.add_argument("zeek_log")
    args = parser.parse_args()

    started = time.time()
    extracted = extract_flows(args.pcap)
    predictions = predict_batch(extracted.flows)
    seconds = time.time() - started
    connections = read_zeek_log(args.zeek_log)

    predicted = defaultdict(Counter)
    alerts = Counter()
    unmatched = ambiguous = 0
    for flow, prediction in zip(extracted.flows, predictions):
        # Zeek may split what we see as one flow, so match on overlapping time.
        flow_end = flow["start_time"] + flow["flow_duration"] / 1e6
        candidates = [
            c for c in connections.get(
                _key(flow["proto"], flow["src_ip"], flow["src_port"], flow["dst_ip"], flow["dst_port"]), [])
            if c["start"] <= flow_end + TIME_TOLERANCE_S and c["end"] >= flow["start_time"] - TIME_TOLERANCE_S
        ]
        truths = {c["truth"] for c in candidates}
        if not truths:
            unmatched += 1
        elif len(truths) > 1:
            ambiguous += 1
        else:
            truth = truths.pop()
            predicted[truth][prediction["label"]] += 1
            alerts[truth] += prediction["label"] != "Normal" and prediction["confidence"] >= ALERT_THRESHOLD
            for c in candidates:
                c["scored"] = True
                c["flagged"] |= prediction["label"] != "Normal"

    by_truth = defaultdict(Counter)
    for c in (c for group in connections.values() for c in group):
        by_truth[c["truth"]].update(total=1, scored=c["scored"], flagged_as_attack=c["flagged"])

    result = {
        "model_version": get_metadata()["model_version"],
        "flows_classified": len(extracted.flows),
        "flows_not_classified": dict(extracted.not_classified),
        "flows_unmatched": unmatched,
        "flows_ambiguous": ambiguous,
        "flows_by_truth": {k: {"judged": sum(v.values()), "alerted": alerts[k]} for k, v in sorted(predicted.items())},
        "seconds": round(seconds, 1),
        "ground_truth_connections": {k: dict(v) for k, v in sorted(by_truth.items())},
        "predicted_labels_by_truth": {k: dict(v.most_common()) for k, v in sorted(predicted.items())},
    }
    print(json.dumps({args.name: result}, indent=2))

    path = os.path.join(_BASE, OUTPUT)
    existing = {}
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            existing = json.load(f)
    _write_json(OUTPUT, {**existing, args.name: result})


if __name__ == "__main__":
    main()
