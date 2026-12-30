"""
deepdetect API - Main application
"""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from api.config import API_VERSION, CORS_ORIGINS, MAX_UPLOAD_BYTES
from api.routers import alerts, analyze, auth, events, model_info, upload, ws
from model.infer import ModelUnavailable, load_model

logger = logging.getLogger("uvicorn.error")
MULTIPART_OVERHEAD = 64 * 1024


@asynccontextmanager
async def lifespan(app: FastAPI):
    if not load_model():
        logger.warning("No trained model found: analysis is unavailable. Run: python -m model.train")
    yield


app = FastAPI(
    title="deepdetect API",
    description="Machine learning-based network intrusion detection system",
    version=API_VERSION,
    lifespan=lifespan,
)


@app.middleware("http")
async def limit_body_size(request: Request, call_next):
    """Refuse oversized bodies before they are read or parsed."""
    if request.method in ("POST", "PUT", "PATCH"):
        length = request.headers.get("content-length", "")
        if not length.isdigit():
            return JSONResponse({"detail": "Content-Length required"}, 411)
        if int(length) > MAX_UPLOAD_BYTES + MULTIPART_OVERHEAD:
            return JSONResponse({"detail": "File too large (max 50 MB)"}, 413)
    return await call_next(request)


# Added last so that it also covers the responses above.
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.exception_handler(ModelUnavailable)
async def model_unavailable(request: Request, exc: ModelUnavailable):
    return JSONResponse({"detail": "No trained model is installed on the server"}, 503)


app.include_router(auth.router)
app.include_router(analyze.router,    tags=["Analysis"])
app.include_router(events.router,     tags=["Events"])
app.include_router(alerts.router,     tags=["Alerts"])
app.include_router(upload.router,     tags=["Upload"])
app.include_router(ws.router,         tags=["WebSocket"])
app.include_router(model_info.router, tags=["Model"])


@app.get("/health")
def health():
    return {"status": "ok", "version": API_VERSION, "service": "deepdetect API"}


@app.get("/")
def root():
    return {"message": "deepdetect API", "docs": "/docs", "health": "/health"}
