"""
Bulletproof 검증 엔드포인트 (bulletproof_server 모듈 통합)
"""
import os
import time
from fastapi import APIRouter, Request, HTTPException
from loguru import logger

# bulletproof_server 모듈 import
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from crypto.bulletproof_server import validate_and_verify
from api.utils.nonce_cache import get_nonce_cache
from api.utils.metrics_tracker import get_metrics_tracker

router = APIRouter()

@router.post("/api/v1/verify/bulletproof")
async def verify_bulletproof_new(request: Request):
    """
    Bulletproof 검증 엔드포인트 (bulletproof_server 모듈 사용)

    - Pydantic V2 스키마 검증
    - Fiat-Shamir 챌린지 계산/비교
    - FS[y], FS[z], FS[x] 로그 출력
    """
    start_time = time.perf_counter()

    logger.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
    logger.info("Bulletproof verification request received")

    try:
        # 요청 JSON 파싱
        data = await request.json()

        # Nonce 재사용 방지 (센서 ID + nonce 조합)
        nonce_cache = get_nonce_cache()
        metrics = get_metrics_tracker()
        sensor_id = data.get("sensor", "unknown")
        nonce = data.get("nonce", "")

        if sensor_id and nonce:
            if not nonce_cache.check_and_store(sensor_id, nonce):
                logger.warning(f"⚠️  Nonce reuse detected: sensor={sensor_id}, nonce={nonce[:16]}...")
                processing_time_ms = (time.perf_counter() - start_time) * 1000

                # 메트릭 기록
                metrics.record_event(
                    mode=data.get("mode", "UNKNOWN"),
                    result="fail",
                    latency_ms=processing_time_ms,
                    reason="nonce_reuse",
                    sensor_id=sensor_id,
                    nonce=nonce
                )

                return {
                    "ok": False,
                    "error": "nonce-reuse",
                    "message": f"Nonce reuse detected for sensor '{sensor_id}'",
                    "processing_time_ms": round(processing_time_ms, 3)
                }

        # bulletproof_server 모듈로 검증
        result = validate_and_verify(data)

        # 처리 시간 추가
        processing_time_ms = (time.perf_counter() - start_time) * 1000
        result['processing_time_ms'] = round(processing_time_ms, 3)

        # 메트릭 기록
        mode = data.get("mode", "UNKNOWN")
        result_status = "ok" if result.get('ok') else "fail"
        reason = None
        if not result.get('ok'):
            if result.get('reason'):
                reason = result['reason'].replace('-', '_')
            elif result.get('error'):
                reason = result['error'].replace('-', '_')

        # RAW 모드일 때만 raw_value 추출
        raw_value = None
        if mode == "RAW":
            raw_value = data.get("raw_value")

        metrics.record_event(
            mode=mode,
            result=result_status,
            latency_ms=processing_time_ms,
            reason=reason,
            sensor_id=sensor_id,
            raw_value=raw_value,
            nonce=nonce
        )

        # 로그 출력
        if result.get('ok'):
            logger.info(f"✅ Verification SUCCESS: {result.get('message', '')}")
        else:
            if result.get('reason') == 'challenge-mismatch':
                logger.warning(f"❌ Challenge mismatch: {result.get('message', '')}")
            elif result.get('error') == 'invalid-schema':
                logger.error(f"❌ Schema validation failed: {result.get('message', '')}")
            else:
                logger.error(f"❌ Verification failed: {result}")

        logger.info(f"Processing time: {processing_time_ms:.3f}ms")
        logger.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")

        return result

    except Exception as e:
        processing_time_ms = (time.perf_counter() - start_time) * 1000
        logger.exception(f"Unexpected error: {e}")
        logger.info("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")

        # 메트릭 기록
        try:
            metrics = get_metrics_tracker()
            metrics.record_event(
                mode=data.get("mode", "UNKNOWN") if 'data' in locals() else "UNKNOWN",
                result="fail",
                latency_ms=processing_time_ms,
                reason="internal_error",
                sensor_id=data.get("sensor", "unknown") if 'data' in locals() else "unknown",
                nonce=data.get("nonce", None) if 'data' in locals() else None
            )
        except:
            pass

        return {
            "ok": False,
            "error": "internal-error",
            "message": str(e),
            "processing_time_ms": round(processing_time_ms, 3)
        }
