"""
실시간 메트릭 추적 모듈

메모리 기반으로 최근 요청 50개를 추적하고 통계를 제공합니다.
"""
import time
from typing import List, Dict, Optional
from threading import Lock
from dataclasses import dataclass, asdict
from collections import deque


@dataclass
class VerificationEvent:
    """검증 이벤트 데이터"""
    timestamp: float
    mode: str  # ZK_ONLY, RAW, SENSOR_VALUE
    result: str  # ok, fail
    reason: Optional[str] = None  # challenge_mismatch, nonce_reuse, domain_mismatch, invalid_schema, internal_error, math_verification_failed, validation_error
    latency_ms: float = 0.0
    sensor_id: Optional[str] = None
    raw_value: Optional[float] = None  # RAW 모드일 때만 기록
    nonce: Optional[str] = None  # nonce 값 저장
    validation_error_type: Optional[str] = None  # challenge_format, opening_conversion, ec_point_length, field_missing
    structural_issue: Optional[str] = None  # L_R_length_mismatch, inner_product_error
    equation_match: Optional[bool] = None  # 메인 방정식 일치 여부 (left == right)
    ipp_invalid_round: Optional[int] = None  # IPP 포인트 파싱 에러 발생 라운드 (없으면 None)


class MetricsTracker:
    """
    메트릭 추적 싱글톤 클래스

    최근 50개 이벤트를 메모리에 보관하고 통계를 제공합니다.
    """

    def __init__(self, max_events: int = 50):
        self._events: deque = deque(maxlen=max_events)
        self._lock = Lock()
        self._total_requests = 0

    def record_event(
        self,
        mode: str,
        result: str,
        latency_ms: float,
        reason: Optional[str] = None,
        sensor_id: Optional[str] = None,
        raw_value: Optional[float] = None,
        nonce: Optional[str] = None,
        validation_error_type: Optional[str] = None,
        structural_issue: Optional[str] = None,
        equation_match: Optional[bool] = None,
        ipp_invalid_round: Optional[int] = None
    ):
        """이벤트 기록"""
        event = VerificationEvent(
            timestamp=time.time(),
            mode=mode,
            result=result,
            reason=reason,
            latency_ms=latency_ms,
            sensor_id=sensor_id,
            raw_value=raw_value,
            nonce=nonce,
            validation_error_type=validation_error_type,
            structural_issue=structural_issue,
            equation_match=equation_match,
            ipp_invalid_round=ipp_invalid_round
        )

        with self._lock:
            self._events.append(event)
            self._total_requests += 1

    def get_summary(self) -> Dict:
        """통계 요약 반환"""
        with self._lock:
            events_list = list(self._events)
            total_requests = self._total_requests

        # 서버 모드 감지 (환경 변수)
        import os
        bulletproof_dev_mode = os.getenv('BULLETPROOF_DEV_MODE', 'true').lower() == 'true'
        server_mode = "DEVELOPMENT" if bulletproof_dev_mode else "PRODUCTION"
        mode_description = "Structural verification only" if bulletproof_dev_mode else "Full cryptographic verification"

        if not events_list:
            return {
                "server_mode": {
                    "mode": server_mode,
                    "description": mode_description,
                    "bulletproof_dev_mode": bulletproof_dev_mode
                },
                "summary": {
                    "total_requests": total_requests,
                    "count_by_mode": {},
                    "count_by_result": {},
                    "challenge_mismatch": 0,
                    "nonce_reuse": 0,
                    "domain_mismatch": 0,
                    "invalid_schema": 0,
                    "internal_error": 0,
                    "math_verification_failed": 0,
                    "avg_latency_ms": 0.0,
                    "min_latency_ms": 0.0,
                    "max_latency_ms": 0.0
                },
                "sensors": {},
                "last_events": []
            }

        # 모드별 카운트
        count_by_mode = {}
        for event in events_list:
            count_by_mode[event.mode] = count_by_mode.get(event.mode, 0) + 1

        # 결과별 카운트
        count_by_result = {}
        for event in events_list:
            count_by_result[event.result] = count_by_result.get(event.result, 0) + 1

        # 에러 타입별 카운트
        challenge_mismatch = sum(1 for e in events_list if e.reason == "challenge_mismatch")
        nonce_reuse = sum(1 for e in events_list if e.reason == "nonce_reuse")
        domain_mismatch = sum(1 for e in events_list if e.reason == "domain_mismatch")
        invalid_schema = sum(1 for e in events_list if e.reason == "invalid_schema")
        internal_error = sum(1 for e in events_list if e.reason == "internal_error")
        math_verification_failed = sum(1 for e in events_list if e.reason == "math_verification_failed")

        # Validation 오류 카운트
        validation_errors = sum(1 for e in events_list if e.validation_error_type is not None)
        challenge_format_errors = sum(1 for e in events_list if e.validation_error_type == "challenge_format")
        opening_conversion_errors = sum(1 for e in events_list if e.validation_error_type == "opening_conversion")
        ec_point_length_errors = sum(1 for e in events_list if e.validation_error_type == "ec_point_length")

        # 구조적 이슈 카운트
        structural_issues = sum(1 for e in events_list if e.structural_issue is not None)
        l_r_length_mismatches = sum(1 for e in events_list if e.structural_issue == "L_R_length_mismatch")
        inner_product_errors = sum(1 for e in events_list if e.structural_issue == "inner_product_error")

        # 레이턴시 통계
        latencies = [e.latency_ms for e in events_list]
        avg_latency = sum(latencies) / len(latencies) if latencies else 0.0
        min_latency = min(latencies) if latencies else 0.0
        max_latency = max(latencies) if latencies else 0.0

        # 센서별 통계 (DM-FT03, DM-PIT01 등)
        sensor_stats = {}
        for event in events_list:
            if event.sensor_id:
                if event.sensor_id not in sensor_stats:
                    sensor_stats[event.sensor_id] = {
                        "total": 0,
                        "ok": 0,
                        "fail": 0,
                        "math_verification_failed": 0,
                        "nonce_reuse": 0,
                        "validation_errors": 0,
                        "structural_issues": 0,
                        "latencies": [],
                        "recent_events": []
                    }

                stats = sensor_stats[event.sensor_id]
                stats["total"] += 1
                if event.result == "ok":
                    stats["ok"] += 1
                else:
                    stats["fail"] += 1
                if event.reason == "math_verification_failed":
                    stats["math_verification_failed"] += 1
                if event.reason == "nonce_reuse":
                    stats["nonce_reuse"] += 1
                if event.validation_error_type:
                    stats["validation_errors"] += 1
                if event.structural_issue:
                    stats["structural_issues"] += 1
                stats["latencies"].append(event.latency_ms)
                stats["recent_events"].append({
                    "timestamp": event.timestamp,
                    "result": event.result,
                    "reason": event.reason,
                    "latency_ms": round(event.latency_ms, 3),
                    "validation_error": event.validation_error_type,
                    "structural_issue": event.structural_issue
                })

        # 센서별 통계 계산 및 정리
        sensors = {}
        for sensor_id, stats in sensor_stats.items():
            avg_lat = sum(stats["latencies"]) / len(stats["latencies"]) if stats["latencies"] else 0.0
            success_rate = (stats["ok"] / stats["total"] * 100) if stats["total"] > 0 else 0.0

            # 최근 20개 latency 계산
            recent_20_latencies = stats["latencies"][-20:]
            min_lat_20 = min(recent_20_latencies) if recent_20_latencies else 0.0
            max_lat_20 = max(recent_20_latencies) if recent_20_latencies else 0.0
            avg_lat_20 = sum(recent_20_latencies) / len(recent_20_latencies) if recent_20_latencies else 0.0

            sensors[sensor_id] = {
                "total_requests": stats["total"],
                "ok_count": stats["ok"],
                "fail_count": stats["fail"],
                "success_rate": round(success_rate, 2),
                "math_verification_failed": stats["math_verification_failed"],
                "nonce_reuse": stats["nonce_reuse"],
                "validation_errors": stats["validation_errors"],
                "structural_issues": stats["structural_issues"],
                "avg_latency_ms": round(avg_lat, 3),
                "recent_20_latency": {
                    "avg": round(avg_lat_20, 3),
                    "min": round(min_lat_20, 3),
                    "max": round(max_lat_20, 3),
                    "values": [round(l, 3) for l in recent_20_latencies]
                },
                "recent_20_events": stats["recent_events"][-20:]  # 최근 20개
            }

        # 새로운 메트릭 계산
        # 1. last_verification_equation_match_ratio: 최근 이벤트에서 equation_match가 True인 비율
        equation_match_count = sum(1 for e in events_list if e.equation_match is True)
        equation_check_count = sum(1 for e in events_list if e.equation_match is not None)
        equation_match_ratio = (equation_match_count / equation_check_count * 100) if equation_check_count > 0 else None

        # 2. dev_mode_strict_enabled: 환경변수에서 읽기
        import os
        dev_mode_strict = os.getenv('BULLETPROOF_STRICT_MATH_IN_DEV', 'false').lower() == 'true'

        # 3. last_invalid_point_round: 가장 최근 IPP 포인트 파싱 에러 라운드
        last_invalid_round = None
        for e in reversed(events_list):
            if e.ipp_invalid_round is not None:
                last_invalid_round = e.ipp_invalid_round
                break

        # 최근 이벤트 (최신순)
        last_events = []
        for e in reversed(events_list):
            event_dict = {
                "timestamp": e.timestamp,
                "mode": e.mode,
                "result": e.result,
                "reason": e.reason,
                "latency_ms": round(e.latency_ms, 3),
                "sensor_id": e.sensor_id,
                "nonce": e.nonce  # nonce 항상 포함
            }
            # RAW 모드일 때만 raw_value 포함, ZK_ONLY는 필드 자체를 제외
            if e.mode == "RAW" and e.raw_value is not None:
                event_dict["raw_value"] = e.raw_value
            # equation_match 포함 (있을 경우만)
            if e.equation_match is not None:
                event_dict["equation_match"] = e.equation_match
            # ipp_invalid_round 포함 (있을 경우만)
            if e.ipp_invalid_round is not None:
                event_dict["ipp_invalid_round"] = e.ipp_invalid_round
            last_events.append(event_dict)

        return {
            "server_mode": {
                "mode": server_mode,
                "description": mode_description,
                "bulletproof_dev_mode": bulletproof_dev_mode,
                "strict_math_in_dev": dev_mode_strict
            },
            "summary": {
                "total_requests": total_requests,
                "count_by_mode": count_by_mode,
                "count_by_result": count_by_result,
                "challenge_mismatch": challenge_mismatch,
                "nonce_reuse": nonce_reuse,
                "domain_mismatch": domain_mismatch,
                "invalid_schema": invalid_schema,
                "internal_error": internal_error,
                "math_verification_failed": math_verification_failed,
                "validation_errors": validation_errors,
                "challenge_format_errors": challenge_format_errors,
                "opening_conversion_errors": opening_conversion_errors,
                "ec_point_length_errors": ec_point_length_errors,
                "structural_issues": structural_issues,
                "l_r_length_mismatches": l_r_length_mismatches,
                "inner_product_errors": inner_product_errors,
                "avg_latency_ms": round(avg_latency, 3),
                "min_latency_ms": round(min_latency, 3),
                "max_latency_ms": round(max_latency, 3),
                "equation_match_ratio": round(equation_match_ratio, 2) if equation_match_ratio is not None else None,
                "equation_check_count": equation_check_count,
                "last_invalid_point_round": last_invalid_round,
                "ready_for_production": total_requests >= 40 and count_by_result.get('ok', 0) / total_requests >= 0.95 if total_requests > 0 else False
            },
            "sensors": sensors,
            "last_events": last_events
        }

    def clear(self):
        """모든 이벤트 초기화"""
        with self._lock:
            self._events.clear()
            self._total_requests = 0


# 전역 싱글톤 인스턴스
_metrics_tracker = MetricsTracker(max_events=50)


def get_metrics_tracker() -> MetricsTracker:
    """메트릭 트래커 인스턴스 반환"""
    return _metrics_tracker
