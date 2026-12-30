"""
deepdetect - WebSocket router
/ws - pushes new events and alerts to logged-in dashboards.

The client must send {"type": "auth", "token": "<JWT>"} as its first message.
The token is not accepted in the URL, because URLs end up in server logs.
"""

import asyncio
import json

from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect, status
from fastapi.concurrency import run_in_threadpool

from api.db import crud
from api.dependencies import user_from_token

router = APIRouter()

AUTH_TIMEOUT_SECONDS = 5
PING_SECONDS = 25


class ConnectionManager:
    def __init__(self):
        self.active: set[WebSocket] = set()

    async def broadcast(self, payload: dict):
        for ws in list(self.active):
            try:
                await ws.send_json(payload)
            except Exception:
                self.active.discard(ws)


manager = ConnectionManager()


async def broadcast_event(event_data: dict):
    await manager.broadcast({"type": "new_event", "data": event_data})


async def broadcast_alert(alert_counts: dict):
    await manager.broadcast({"type": "new_alert", "data": alert_counts})


async def broadcast_pcap_complete(summary: dict):
    await manager.broadcast({"type": "pcap_complete", "data": summary})


async def _authenticate(websocket: WebSocket) -> str | None:
    """Return the client's token if its first message is a valid login."""
    try:
        text = await asyncio.wait_for(websocket.receive_text(), AUTH_TIMEOUT_SECONDS)
        message = json.loads(text)
        token = message["token"] if message["type"] == "auth" else None
        await run_in_threadpool(user_from_token, token)
        return token
    except (asyncio.TimeoutError, ValueError, KeyError, TypeError, HTTPException):
        return None


@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    try:
        token = await _authenticate(websocket)
        if token is None:
            await websocket.close(status.WS_1008_POLICY_VIOLATION)
            return

        counts = await run_in_threadpool(crud.get_alert_count)
        await websocket.send_json({"type": "connected", "alert_count": counts})
        manager.active.add(websocket)

        while True:
            try:
                await asyncio.wait_for(websocket.receive_text(), PING_SECONDS)
            except asyncio.TimeoutError:
                await websocket.send_json({"type": "ping"})
            # Drop the connection once the token expires or the user is disabled.
            try:
                await run_in_threadpool(user_from_token, token)
            except HTTPException:
                await websocket.close(status.WS_1008_POLICY_VIOLATION)
                return
    except (WebSocketDisconnect, RuntimeError):
        pass   # client went away
    finally:
        manager.active.discard(websocket)
