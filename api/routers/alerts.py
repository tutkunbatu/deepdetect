"""
deepdetect - Alerts Router
GET  /alerts          — list active alerts
GET  /alerts/count    — alert count summary
DELETE /alerts/{id}   — dismiss an alert
"""

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from api.db import crud
from api.dependencies import get_current_user
from api.schemas import AlertCountResponse, AlertResponse
from typing import List

router = APIRouter()


@router.get("/alerts", response_model=List[AlertResponse])
def list_alerts(
    include_dismissed: bool = Query(False),
    limit: int = Query(100, ge=1, le=500),
    current_user=Depends(get_current_user),
):
    """Retrieve recent alerts. Dismissed alerts excluded by default."""
    return crud.list_alerts(include_dismissed=include_dismissed, limit=limit)


@router.get("/alerts/count", response_model=AlertCountResponse)
def alert_count(current_user=Depends(get_current_user)):
    """Return active alert counts by severity."""
    return AlertCountResponse(**crud.get_alert_count())


@router.delete("/alerts/{alert_id}")
def dismiss_alert(
    alert_id: str,
    request: Request,
    current_user=Depends(get_current_user),
):
    """Dismiss an alert (mark as reviewed)."""
    success = crud.dismiss_alert(alert_id, current_user.username)
    if not success:
        raise HTTPException(404, f"Alert {alert_id} not found")

    crud.log_action(
        action="dismiss_alert",
        username=current_user.username,
        user_id=current_user.id,
        endpoint=f"/alerts/{alert_id}",
        detail={"alert_id": alert_id},
        ip_address=request.client.host if request.client else None,
    )
    return {"status": "dismissed", "alert_id": alert_id}
