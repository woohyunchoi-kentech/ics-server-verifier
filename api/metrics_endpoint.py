"""
메트릭 엔드포인트 (프로덕션 버전)
대시보드 HTML 제거, 핵심 API만 유지
"""
from fastapi import APIRouter
from api.utils.metrics_tracker import get_metrics_tracker

router = APIRouter()


@router.get("/api/v1/metrics/summary")
async def get_metrics_summary():
    """
    메트릭 요약 반환 (프로덕션 API)

    Returns:
        {
            "summary": {
                "total_requests": int,
                "count_by_mode": dict,
                "count_by_result": dict,
                "challenge_mismatch": int,
                "nonce_reuse": int,
                "domain_mismatch": int,
                "invalid_schema": int,
                "internal_error": int,
                "avg_latency_ms": float,
                "min_latency_ms": float,
                "max_latency_ms": float
            },
            "last_events": [...]
        }
    """
    metrics = get_metrics_tracker()
    return metrics.get_summary()
