"""
API Request/Response 스키마 정의
"""
from typing import Optional, Dict, Any, Literal
from pydantic import BaseModel, Field


class PedersenOpening(BaseModel):
    """Pedersen Commitment Opening 데이터"""
    x: int = Field(..., description="Sensor value (scaled by ×1000)")
    r: int = Field(..., description="Blinding factor")


class BulletproofVerificationRequest(BaseModel):
    """
    Bulletproof 검증 요청 스키마

    후방 호환성: 기존 클라이언트는 type 없이 전송 가능 (기본값: "zk_only")
    """
    # 기존 필드 (필수)
    commitment: str = Field(..., description="Pedersen commitment V (hex)")
    proof: Optional[Dict[str, Any]] = Field(None, description="Bulletproof data")
    range_min: int = Field(0, description="Range minimum")
    range_max: int = Field(4294967295, description="Range maximum (2^32-1)")

    # 새로운 필드 (선택적)
    type: Literal["zk_only", "normal", "alert", "raw"] = Field(
        "zk_only",
        description="Verification policy type"
    )
    sensor: Optional[str] = Field(None, description="Sensor identifier")
    ts: Optional[float] = Field(None, description="Timestamp (epoch seconds)")
    nonce: Optional[str] = Field(None, description="Nonce for replay prevention")
    opening: Optional[PedersenOpening] = Field(None, description="Selective opening data")

    class Config:
        json_schema_extra = {
            "examples": [
                {
                    "commitment": "034d775...",
                    "proof": {"A": "0368f8...", "S": "02cc2b...", "...": "..."},
                    "range_min": 0,
                    "range_max": 4294967295,
                    "type": "zk_only"
                },
                {
                    "commitment": "034d775...",
                    "proof": {"A": "0368f8...", "S": "02cc2b...", "...": "..."},
                    "range_min": 0,
                    "range_max": 100000,
                    "type": "alert",
                    "sensor": "TEMP_01",
                    "ts": 1699999999.123,
                    "nonce": "abc123...",
                    "opening": {"x": 85000, "r": 12345678}
                }
            ]
        }


class BulletproofVerificationResponse(BaseModel):
    """Bulletproof 검증 응답 스키마"""
    verified: bool = Field(..., description="Overall verification result")
    mode: str = Field(..., description="Verification mode used")
    processing_time_ms: float = Field(..., description="Processing time in milliseconds")

    # 선택적 필드 (모드에 따라 다름)
    zk_ok: Optional[bool] = Field(None, description="ZK proof verification result")
    opening_ok: Optional[bool] = Field(None, description="Opening verification result")
    proof_size_bytes: Optional[int] = Field(None, description="Proof size in bytes")
    error_message: Optional[str] = Field(None, description="Error message if verification failed")

    # 디버그/로깅용
    sensor: Optional[str] = Field(None, description="Sensor identifier (echoed)")
    timestamp: Optional[float] = Field(None, description="Server timestamp")

    class Config:
        json_schema_extra = {
            "examples": [
                {
                    "verified": True,
                    "mode": "zk_only",
                    "processing_time_ms": 52.66,
                    "proof_size_bytes": 1547
                },
                {
                    "verified": True,
                    "mode": "alert",
                    "processing_time_ms": 15.23,
                    "zk_ok": True,
                    "opening_ok": True,
                    "sensor": "TEMP_01",
                    "timestamp": 1699999999.456
                },
                {
                    "verified": False,
                    "mode": "alert",
                    "processing_time_ms": 12.45,
                    "zk_ok": True,
                    "opening_ok": False,
                    "error_message": "Pedersen opening verification failed"
                }
            ]
        }
