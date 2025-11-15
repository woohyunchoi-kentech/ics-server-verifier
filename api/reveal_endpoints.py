"""
센서 RAW 값 Reveal API 엔드포인트
================================

권한 있는 운영자가 명시적으로 센서의 RAW 값을 조회할 수 있는 API
- 기본 모니터링 화면에서는 RAW 값 자동 노출 금지
- 운영자가 "Reveal" 버튼을 눌렀을 때만 서버가 RAW 값 반환
- API Key 기반 인증/인가 필수
"""

from typing import List, Dict, Any, Optional
from fastapi import APIRouter, HTTPException, Depends, Query, status
from pydantic import BaseModel, Field
from loguru import logger

from api.auth import verify_admin_api_key
from storage.reveal_storage import get_reveal_storage, SensorRevealData

# 라우터 생성
router = APIRouter(prefix="/api/v1/reveal", tags=["Reveal"])


# =============================================================================
# Response 모델
# =============================================================================

class RevealItem(BaseModel):
    """Reveal API 응답 항목"""
    ts: str = Field(..., description="ISO 8601 타임스탬프")
    raw_value: float = Field(..., description="센서 RAW 값 (부동소수)")
    scaled_value: int = Field(..., description="스케일된 정수 값")
    commitment: str = Field(..., description="Pedersen commitment (hex)")
    nonce: str = Field(..., description="Nonce (hex)")
    verified: bool = Field(..., description="검증 성공 여부")


class RevealLatestResponse(BaseModel):
    """GET /api/v1/reveal/latest 응답"""
    sensor: str = Field(..., description="센서 ID")
    count: int = Field(..., description="반환된 항목 수")
    items: List[RevealItem] = Field(..., description="데이터 항목 리스트")


class RevealByNonceResponse(BaseModel):
    """GET /api/v1/reveal/by-nonce 응답"""
    sensor: str = Field(..., description="센서 ID")
    ts: str = Field(..., description="ISO 8601 타임스탬프")
    raw_value: float = Field(..., description="센서 RAW 값 (부동소수)")
    scaled_value: int = Field(..., description="스케일된 정수 값")
    commitment: str = Field(..., description="Pedersen commitment (hex)")
    nonce: str = Field(..., description="Nonce (hex)")
    verified: bool = Field(..., description="검증 성공 여부")


class RevealStatsResponse(BaseModel):
    """GET /api/v1/reveal/stats 응답"""
    total_stored: int
    total_sensors: int
    sensors: Dict[str, Any]


# =============================================================================
# API 엔드포인트
# =============================================================================

@router.get("/latest", response_model=RevealLatestResponse)
async def get_latest_reveals(
    sensor: str = Query(..., description="센서 ID (예: DM-FT03, DM-PIT01)"),
    limit: int = Query(20, ge=1, le=100, description="최근 N개 (기본 20, 최대 100)"),
    api_key: str = Depends(verify_admin_api_key)
):
    """
    특정 센서의 최근 N개 RAW 값 조회

    **권한**: Admin API Key 필요

    **사용 시나리오**:
    - 웹 UI에서 운영자가 특정 센서의 "Reveal" 버튼 클릭
    - 최근 센서 값들을 확인하여 이상 패턴 분석

    **보안**:
    - 로그에는 "reveal 요청 발생" 정도만 기록
    - RAW 값 전체는 로그에 남기지 않음
    """
    try:
        # Reveal 요청 로그 (RAW 값은 로그에 남기지 않음)
        logger.info(f"[REVEAL] operator=admin sensor={sensor} mode=latest limit={limit}")

        # 저장소에서 데이터 조회
        storage = get_reveal_storage()
        data_list = storage.get_latest(sensor, limit=limit)

        if not data_list:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"No data found for sensor: {sensor}"
            )

        # 응답 변환
        items = [
            RevealItem(**data.to_reveal_response())
            for data in data_list
        ]

        return RevealLatestResponse(
            sensor=sensor,
            count=len(items),
            items=items
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"[REVEAL] Error in get_latest_reveals: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to retrieve reveal data: {str(e)}"
        )


@router.get("/by-nonce", response_model=RevealByNonceResponse)
async def get_reveal_by_nonce(
    sensor: str = Query(..., description="센서 ID (예: DM-FT03, DM-PIT01)"),
    nonce: str = Query(..., description="특정 요청의 nonce (hex string)"),
    api_key: str = Depends(verify_admin_api_key)
):
    """
    특정 nonce에 해당하는 센서 RAW 값 조회

    **권한**: Admin API Key 필요

    **사용 시나리오**:
    - 특정 검증 요청의 상세 정보 확인
    - 디버깅 및 문제 추적

    **보안**:
    - 로그에는 "reveal 요청 발생" 정도만 기록
    - RAW 값 전체는 로그에 남기지 않음
    """
    try:
        # Reveal 요청 로그 (RAW 값은 로그에 남기지 않음)
        logger.info(f"[REVEAL] operator=admin sensor={sensor} mode=by-nonce nonce={nonce[:12]}...")

        # 저장소에서 데이터 조회
        storage = get_reveal_storage()
        data = storage.get_by_nonce(sensor, nonce)

        if not data:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"No data found for sensor={sensor}, nonce={nonce}"
            )

        # 응답 변환
        response_data = data.to_reveal_response()
        return RevealByNonceResponse(
            sensor=sensor,
            **response_data
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"[REVEAL] Error in get_reveal_by_nonce: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to retrieve reveal data: {str(e)}"
        )


@router.get("/stats", response_model=RevealStatsResponse)
async def get_reveal_stats(
    api_key: str = Depends(verify_admin_api_key)
):
    """
    Reveal 저장소 통계 조회

    **권한**: Admin API Key 필요

    **반환 정보**:
    - 총 저장된 데이터 개수
    - 센서별 저장 현황
    - 저장소 용량 정보
    """
    try:
        logger.info(f"[REVEAL] operator=admin mode=stats")

        storage = get_reveal_storage()
        stats = storage.get_stats()

        return RevealStatsResponse(**stats)

    except Exception as e:
        logger.error(f"[REVEAL] Error in get_reveal_stats: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to retrieve reveal stats: {str(e)}"
        )


@router.get("/sensors")
async def get_all_sensors(
    api_key: str = Depends(verify_admin_api_key)
):
    """
    모든 센서 ID 목록 조회

    **권한**: Admin API Key 필요
    """
    try:
        logger.info(f"[REVEAL] operator=admin mode=list_sensors")

        storage = get_reveal_storage()
        sensors = storage.get_all_sensors()

        return {
            "sensors": sensors,
            "count": len(sensors)
        }

    except Exception as e:
        logger.error(f"[REVEAL] Error in get_all_sensors: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to retrieve sensor list: {str(e)}"
        )
