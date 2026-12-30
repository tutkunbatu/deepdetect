"""
deepdetect - Events Router
"""

from fastapi import APIRouter, Depends, Query
from api.schemas import EventResponse
from api.db import crud
from api.dependencies import get_current_user
from typing import List

router = APIRouter()


@router.get("/events/stats")
def event_stats(current_user=Depends(get_current_user)):
    """Aggregate counts across ALL events — used by dashboard stat cards."""
    return crud.get_event_stats()


@router.get("/events", response_model=List[EventResponse])
def list_events(
    limit: int = Query(50, ge=1, le=1000),
    current_user=Depends(get_current_user),
):
    """Retrieve recent detection events."""
    return crud.list_events(limit=limit)
