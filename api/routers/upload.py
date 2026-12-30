"""
deepdetect - PCAP upload router (experimental)
POST /upload/pcap - extract flows from a capture and classify each one.
"""

import logging
import os
import shutil
import tempfile
from collections import Counter

from fastapi import APIRouter, BackgroundTasks, Depends, File, HTTPException, Request, UploadFile

from api.config import MAX_UPLOAD_BYTES
from api.db import crud
from api.dependencies import get_current_user
from api.pcap_extractor import PcapError, extract_flows
from api.routers.ws import broadcast_alert, broadcast_pcap_complete
from api.schemas import BatchResult, FlowResult
from model.infer import predict_batch

logger = logging.getLogger(__name__)
router = APIRouter()


# A plain function, so FastAPI runs it in a thread and the server stays responsive.
@router.post("/upload/pcap", response_model=BatchResult)
def upload_pcap(
    request: Request,
    background: BackgroundTasks,
    file: UploadFile = File(...),
    current_user=Depends(get_current_user),
):
    """Upload a capture and classify its flows."""
    filename = os.path.basename(file.filename or "")
    if not filename.lower().endswith((".pcap", ".pcapng", ".cap")):
        raise HTTPException(400, "File must be a .pcap, .pcapng or .cap file")
    if (file.size or 0) > MAX_UPLOAD_BYTES:
        raise HTTPException(413, "File too large (max 50 MB)")

    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as tmp:
        shutil.copyfileobj(file.file, tmp)
    try:
        extracted = extract_flows(tmp.name)
    except PcapError as exc:
        raise HTTPException(422, str(exc)) from exc
    finally:
        os.unlink(tmp.name)

    flows = extracted.flows
    if not flows and not extracted.not_classified:
        raise HTTPException(422, "No IPv4 TCP or UDP traffic found in the file")

    predictions = predict_batch(flows)
    crud.save_events(list(zip(flows, predictions)))

    breakdown = Counter(p["label"] for p in predictions if p["label"] != "Normal")
    attack_count = sum(breakdown.values())
    summary = {
        "filename": filename,
        "total_flows": len(flows),
        "attack_count": attack_count,
        "attack_breakdown": dict(breakdown),
        "not_classified": dict(extracted.not_classified),
    }
    crud.log_action(
        action="upload_pcap",
        username=current_user.username,
        user_id=current_user.id,
        endpoint="/upload/pcap",
        detail=summary,
        ip_address=request.client.host if request.client else None,
    )
    background.add_task(broadcast_pcap_complete, summary)
    if attack_count:
        background.add_task(broadcast_alert, crud.get_alert_count())

    return BatchResult(
        **summary,
        normal_count=len(flows) - attack_count,
        ignored_packets=extracted.ignored_packets,
        flows=[
            FlowResult(
                flow_index=i,
                label=pred["label"],
                confidence=pred["confidence"],
                **{k: flow[k] for k in ("src_ip", "dst_ip", "src_port", "dst_port", "proto")},
            )
            for i, (flow, pred) in enumerate(zip(flows, predictions))
        ],
    )
