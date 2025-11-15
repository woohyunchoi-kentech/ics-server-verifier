"""
RAW 값 조회 내부 API 엔드포인트

실행 순서:
1. Selective Disclosure 센서 서버 시작:
   python3 reveal_server.py --port 9000 --host 0.0.0.0 --ttl 600

2. 센서 클라이언트 실행 (ZK_ONLY + Reveal 버퍼링):
   python3 sensor_client_selective_disclosure.py --server http://192.168.0.11:8085 \
       --sensor DM-PIT01 --csv /path/to/end-test1.csv \
       --reveal-url http://<REVEAL_SERVER_HOST>:9000 --interval 3.0

3. 검증 서버 실행 (환경변수 설정):
   export REVEAL_SERVER_HOST=192.168.0.10  # Reveal 서버 호스트 IP
   python3 server_integrated.py

4. 대시보드에서 RAW 값 조회:
   브라우저에서 http://localhost:8085/dashboard 접속
   → 🔍 Reveal RAW 버튼 클릭
   → RAW 값 모달 확인

환경변수:
  REVEAL_SERVER_HOST: Reveal 서버 호스트 IP (기본값: 192.168.0.11)
  REVEAL_SERVER_PORT: Reveal 서버 포트 (기본값: 9000)
"""
import os
import time
import requests
from fastapi import APIRouter, Request, HTTPException
from pydantic import BaseModel
from loguru import logger
from api.utils.audit_log import get_audit_logger
from api.utils.metrics_tracker import get_metrics_tracker

router = APIRouter()


class RawRevealRequest(BaseModel):
    """RAW 값 조회 요청"""
    sensor_id: str
    nonce: str


@router.post("/api/v1/internal/request-raw")
async def request_raw_value(request: Request, payload: RawRevealRequest):
    """
    ZK_ONLY 이벤트의 RAW 값 조회 요청

    센서의 /api/v1/reveal-raw 엔드포인트로 요청을 전달합니다.
    """
    start_time = time.perf_counter()
    audit_logger = get_audit_logger()
    metrics = get_metrics_tracker()

    # 요청자 IP 추출
    requester_ip = request.client.host if request.client else "unknown"

    logger.info(f"RAW reveal request: sensor={payload.sensor_id}, "
                f"nonce={payload.nonce[:16]}...")

    try:
        # 센서 URL 구성
        # Selective Disclosure 센서 서버는 별도 호스트에서 실행 중 (--host 0.0.0.0)
        # 환경변수 REVEAL_SERVER_HOST, REVEAL_SERVER_PORT로 설정 가능
        reveal_host = os.getenv("REVEAL_SERVER_HOST", "192.168.0.11")
        reveal_port = os.getenv("REVEAL_SERVER_PORT", "9000")
        sensor_url = f"http://{reveal_host}:{reveal_port}"
        reveal_endpoint = f"{sensor_url}/api/v1/reveal-raw"

        logger.debug(f"Reveal server URL: {sensor_url}")

        # 센서에 RAW 값 조회 요청 (sensor_id와 nonce만 전달)
        sensor_request_data = {
            "sensor_id": payload.sensor_id,
            "nonce": payload.nonce
        }

        logger.info(f"Sending reveal request to sensor: {reveal_endpoint}")

        response = requests.post(
            reveal_endpoint,
            json=sensor_request_data,
            timeout=5.0
        )

        processing_time_ms = (time.perf_counter() - start_time) * 1000

        if response.status_code == 200:
            sensor_response = response.json()

            if sensor_response.get("ok"):
                raw_value = sensor_response.get("raw_value")
                event_ts = sensor_response.get("event_ts")  # 센서 응답에서 event_ts 가져오기

                # 감사 로그 기록
                audit_logger.log_raw_reveal_attempt(
                    sensor_id=payload.sensor_id,
                    event_ts=event_ts if event_ts else 0.0,
                    nonce=payload.nonce,
                    result="success",
                    raw_value=raw_value,
                    requester_ip=requester_ip
                )

                # 메트릭 기록
                metrics.record_event(
                    mode="RAW_REVEAL",
                    result="ok",
                    latency_ms=processing_time_ms,
                    sensor_id=payload.sensor_id,
                    raw_value=raw_value
                )

                logger.info(f"RAW reveal success: sensor={payload.sensor_id}, ts={event_ts}, value={raw_value}")

                return {
                    "ok": True,
                    "raw_value": raw_value,
                    "event_ts": event_ts,  # 센서 응답의 event_ts를 반환
                    "sensor_id": payload.sensor_id,
                    "processing_time_ms": round(processing_time_ms, 3)
                }
            else:
                # 센서가 거부
                reason = sensor_response.get("error", "sensor_rejected")

                audit_logger.log_raw_reveal_attempt(
                    sensor_id=payload.sensor_id,
                    event_ts=0.0,
                    nonce=payload.nonce,
                    result="fail",
                    reason=reason,
                    requester_ip=requester_ip
                )

                metrics.record_event(
                    mode="RAW_REVEAL",
                    result="fail",
                    latency_ms=processing_time_ms,
                    reason=reason,
                    sensor_id=payload.sensor_id
                )

                logger.warning(f"RAW reveal failed: sensor={payload.sensor_id}, reason={reason}")

                return {
                    "ok": False,
                    "error": reason,
                    "message": sensor_response.get("message", "Sensor rejected request"),
                    "processing_time_ms": round(processing_time_ms, 3)
                }
        else:
            # HTTP 오류
            reason = f"sensor_http_{response.status_code}"

            audit_logger.log_raw_reveal_attempt(
                sensor_id=payload.sensor_id,
                event_ts=0.0,
                nonce=payload.nonce,
                result="fail",
                reason=reason,
                requester_ip=requester_ip
            )

            metrics.record_event(
                mode="RAW_REVEAL",
                result="fail",
                latency_ms=processing_time_ms,
                reason=reason,
                sensor_id=payload.sensor_id
            )

            logger.warning(f"RAW reveal failed: sensor={payload.sensor_id}, reason={reason}")

            return {
                "ok": False,
                "error": "sensor_error",
                "message": f"Sensor returned HTTP {response.status_code}",
                "processing_time_ms": round(processing_time_ms, 3)
            }

    except requests.exceptions.Timeout:
        processing_time_ms = (time.perf_counter() - start_time) * 1000

        audit_logger.log_raw_reveal_attempt(
            sensor_id=payload.sensor_id,
            event_ts=0.0,
            nonce=payload.nonce,
            result="fail",
            reason="sensor_timeout",
            requester_ip=requester_ip
        )

        metrics.record_event(
            mode="RAW_REVEAL",
            result="fail",
            latency_ms=processing_time_ms,
            reason="sensor_timeout",
            sensor_id=payload.sensor_id
        )

        logger.warning(f"RAW reveal failed: sensor={payload.sensor_id}, reason=sensor_timeout")

        return {
            "ok": False,
            "error": "sensor_timeout",
            "message": "Sensor did not respond in time",
            "processing_time_ms": round(processing_time_ms, 3)
        }

    except requests.exceptions.ConnectionError:
        processing_time_ms = (time.perf_counter() - start_time) * 1000

        audit_logger.log_raw_reveal_attempt(
            sensor_id=payload.sensor_id,
            event_ts=0.0,
            nonce=payload.nonce,
            result="fail",
            reason="sensor_unreachable",
            requester_ip=requester_ip
        )

        metrics.record_event(
            mode="RAW_REVEAL",
            result="fail",
            latency_ms=processing_time_ms,
            reason="sensor_unreachable",
            sensor_id=payload.sensor_id
        )

        logger.warning(f"RAW reveal failed: sensor={payload.sensor_id}, reason=sensor_unreachable")

        return {
            "ok": False,
            "error": "sensor_unreachable",
            "message": f"Cannot connect to sensor at {sensor_url}",
            "processing_time_ms": round(processing_time_ms, 3)
        }

    except Exception as e:
        processing_time_ms = (time.perf_counter() - start_time) * 1000

        audit_logger.log_raw_reveal_attempt(
            sensor_id=payload.sensor_id,
            event_ts=0.0,
            nonce=payload.nonce,
            result="fail",
            reason="internal_error",
            requester_ip=requester_ip
        )

        metrics.record_event(
            mode="RAW_REVEAL",
            result="fail",
            latency_ms=processing_time_ms,
            reason="internal_error",
            sensor_id=payload.sensor_id
        )

        logger.warning(f"RAW reveal failed: sensor={payload.sensor_id}, reason=internal_error")
        logger.exception(f"Internal error details: {e}")

        return {
            "ok": False,
            "error": "internal_error",
            "message": str(e),
            "processing_time_ms": round(processing_time_ms, 3)
        }
