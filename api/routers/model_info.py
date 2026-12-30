"""
deepdetect - Model info router
GET /model/info - metadata of the loaded model
"""

from fastapi import APIRouter, Depends

from api.dependencies import get_current_user
from api.schemas import ModelInfoResponse
from model.infer import get_metadata

router = APIRouter()


@router.get("/model/info", response_model=ModelInfoResponse)
def model_info(current_user=Depends(get_current_user)):
    return get_metadata()
