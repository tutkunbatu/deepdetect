"""
deepdetect - Pydantic schemas
"""

from datetime import datetime, timezone
from typing import Annotated, List, Literal, Optional

from pydantic import AfterValidator, BaseModel, Field, FiniteFloat, IPvAnyAddress, field_validator


def _as_utc(value: datetime) -> datetime:
    """SQLite drops the timezone; without it browsers show the wrong hour."""
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


UtcDatetime = Annotated[datetime, AfterValidator(_as_utc)]


# ─────────────────────── Flow input ──────────────────────────────────────────

class FlowFeature(BaseModel):
    """Network flow features — matches FEATURE_COLS in feature_config.py."""
    src_ip:   IPvAnyAddress = Field(..., description="Source IP address")
    dst_ip:   IPvAnyAddress = Field(..., description="Destination IP address")
    src_port: int   = Field(0,  ge=0, le=65535)
    dst_port: int   = Field(..., ge=0, le=65535)
    proto:    Literal["TCP", "UDP"] = "TCP"

    flow_duration:      FiniteFloat = Field(..., ge=0, le=1e15)
    pkt_fwd:            int = Field(..., ge=0, le=10**15)
    pkt_bwd:            int = Field(..., ge=0, le=10**15)
    bytes_fwd:          int = Field(..., ge=0, le=10**15)
    bytes_bwd:          int = Field(..., ge=0, le=10**15)
    pkt_len_mean:       FiniteFloat = Field(..., ge=0, le=1e15)
    pkt_len_std:        FiniteFloat = Field(..., ge=0, le=1e15)
    pkt_len_max:        FiniteFloat = Field(..., ge=0, le=1e15)
    fwd_iat_mean:       FiniteFloat = Field(..., ge=0, le=1e15)
    bwd_iat_mean:       FiniteFloat = Field(..., ge=0, le=1e15)
    flow_bytes_per_sec: FiniteFloat = Field(..., ge=0, le=1e15)
    flow_pkts_per_sec:  FiniteFloat = Field(..., ge=0, le=1e15)
    down_up_ratio:      FiniteFloat = Field(..., ge=0, le=1e15)

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def _ip_to_str(cls, value) -> str:
        return str(value)

    model_config = {
        "json_schema_extra": {
            "example": {
                "src_ip": "192.168.1.100", "dst_ip": "10.0.0.5",
                "src_port": 54321, "dst_port": 80, "proto": "TCP",
                "flow_duration": 150000, "pkt_fwd": 150, "pkt_bwd": 50,
                "bytes_fwd": 50000, "bytes_bwd": 10000,
                "pkt_len_mean": 300.0, "pkt_len_std": 420.0, "pkt_len_max": 1460.0,
                "fwd_iat_mean": 1000.0, "bwd_iat_mean": 3000.0,
                "flow_bytes_per_sec": 400000.0, "flow_pkts_per_sec": 1333.3,
                "down_up_ratio": 0.0,
            }
        }
    }


# ─────────────────────── SHAP explanation item ───────────────────────────────

class ExplanationItem(BaseModel):
    feature:       str
    display_name:  str
    shap_value:    float
    direction:     Literal["supports", "opposes"]   # relative to the predicted class
    feature_value: float


# ─────────────────────── Prediction response ─────────────────────────────────

class PredictionResponse(BaseModel):
    label:             str
    confidence:        float
    model_version:     str
    event_id:          Optional[str] = None
    shap_explanation:  List[ExplanationItem] = []


# ─────────────────────── Event response ──────────────────────────────────────

class EventResponse(BaseModel):
    id:            str
    src_ip:        str
    dst_ip:        str
    src_port:      int
    dst_port:      int
    proto:         str
    duration:      float
    pkt_fwd:       int
    pkt_bwd:       int
    bytes_fwd:     int
    bytes_bwd:     int
    label:         str
    confidence:    float
    model_version: str
    created_at:    UtcDatetime
    model_config = {"from_attributes": True}


# ─────────────────────── PCAP batch upload ───────────────────────────────────

class FlowResult(BaseModel):
    flow_index:    int
    src_ip:        str
    dst_ip:        str
    src_port:      int
    dst_port:      int
    proto:         str
    label:         str
    confidence:    float


class BatchResult(BaseModel):
    filename:      str
    total_flows:   int
    attack_count:  int
    normal_count:  int
    attack_breakdown: dict[str, int]   # {"DoS": 5, "Port Scan": 2, ...}
    not_classified:   dict[str, int]   # flows the model can't judge, by reason
    ignored_packets:  int              # not IPv4 TCP/UDP
    flows:         List[FlowResult]


# ─────────────────────── Alert ───────────────────────────────────────────────

class AlertResponse(BaseModel):
    id:            str
    event_id:      Optional[str]
    src_ip:        str
    dst_ip:        str
    dst_port:      int
    label:         str
    confidence:    float
    severity:      str
    dismissed:     bool
    dismissed_by:  Optional[str]
    dismissed_at:  Optional[UtcDatetime]
    created_at:    UtcDatetime
    model_config = {"from_attributes": True}


class AlertCountResponse(BaseModel):
    total:  int
    high:   int
    medium: int


# ─────────────────────── Auth ────────────────────────────────────────────────

class UserCreate(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    password: str = Field(..., min_length=10)
    email:    Optional[str] = None
    role:     Literal["analyst", "admin"] = "analyst"

    @field_validator("password")
    @classmethod
    def _fits_bcrypt(cls, value: str) -> str:
        if len(value.encode()) > 72:
            raise ValueError("Password must be at most 72 bytes")
        return value


class UserResponse(BaseModel):
    id:         str
    username:   str
    email:      Optional[str]
    role:       str
    is_active:  bool
    created_at: UtcDatetime
    model_config = {"from_attributes": True}


class Token(BaseModel):
    access_token:  str
    token_type:    str = "bearer"
    role:          str
    username:      str


# ─────────────────────── Audit log ───────────────────────────────────────────

class AuditLogResponse(BaseModel):
    id:         int
    username:   Optional[str]
    action:     str
    endpoint:   Optional[str]
    detail:     Optional[str]
    ip_address: Optional[str]
    created_at: UtcDatetime
    model_config = {"from_attributes": True}


# ─────────────────────── Model info ──────────────────────────────────────────

class FeatureImportance(BaseModel):
    feature:    str
    importance: float


class ModelInfoResponse(BaseModel):
    model_version:   str
    dataset:         str
    accuracy:        float
    macro_f1:        float
    feature_cols:    List[str]
    classes:         List[str]
    top10_features:  List[FeatureImportance]
    per_class_f1:    dict[str, float]
