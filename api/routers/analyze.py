"""
deepdetect - Single-flow analysis router
"""

from fastapi import APIRouter, BackgroundTasks, Depends, Request

from api.db import crud
from api.dependencies import get_current_user
from api.routers.ws import broadcast_alert, broadcast_event
from api.schemas import EventResponse, FlowFeature, PredictionResponse
from model.infer import predict_flow

router = APIRouter()


@router.post("/analyze", response_model=PredictionResponse)
def analyze_flow(
    flow: FlowFeature,
    request: Request,
    background: BackgroundTasks,
    current_user=Depends(get_current_user),
):
    """Classify a network flow and explain the prediction."""
    flow_dict = flow.model_dump()
    prediction = predict_flow(flow_dict)
    event = crud.save_events([(flow_dict, prediction)])[0]

    crud.log_action(
        action="analyze",
        username=current_user.username,
        user_id=current_user.id,
        endpoint="/analyze",
        detail={"label": prediction["label"], "confidence": prediction["confidence"]},
        ip_address=request.client.host if request.client else None,
    )

    background.add_task(broadcast_event, EventResponse.model_validate(event).model_dump(mode="json"))
    if crud.is_alert(prediction):
        background.add_task(broadcast_alert, crud.get_alert_count())
    return PredictionResponse(event_id=event.id, **prediction)
