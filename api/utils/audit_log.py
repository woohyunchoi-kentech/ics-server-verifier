"""
감사 로그 모듈

RAW 값 조회 시도를 기록합니다.
"""
import json
import time
from pathlib import Path
from typing import Optional
from threading import Lock
from dataclasses import dataclass, asdict
from datetime import datetime


@dataclass
class AuditLogEntry:
    """감사 로그 엔트리"""
    timestamp: float
    action: str  # "raw_reveal_request"
    sensor_id: str
    event_ts: float
    nonce: str
    result: str  # "success", "fail"
    operator: str  # "WEB_DASHBOARD", etc.
    reason: Optional[str] = None
    raw_value: Optional[float] = None
    requester_ip: Optional[str] = None


class AuditLogger:
    """
    감사 로그 싱글톤 클래스

    RAW 값 조회 시도를 파일에 기록합니다.
    """

    def __init__(self, log_file: str = "logs/audit.log"):
        self._log_file = Path(log_file)
        self._log_file.parent.mkdir(parents=True, exist_ok=True)
        self._lock = Lock()

    def log_raw_reveal_attempt(
        self,
        sensor_id: str,
        event_ts: float,
        nonce: str,
        result: str,
        operator: str = "WEB_DASHBOARD",
        reason: Optional[str] = None,
        raw_value: Optional[float] = None,
        requester_ip: Optional[str] = None
    ):
        """RAW 값 조회 시도 기록"""
        entry = AuditLogEntry(
            timestamp=time.time(),
            action="raw_reveal_request",
            sensor_id=sensor_id,
            event_ts=event_ts,
            nonce=nonce,
            result=result,
            operator=operator,
            reason=reason,
            raw_value=raw_value,
            requester_ip=requester_ip
        )

        with self._lock:
            with open(self._log_file, 'a') as f:
                log_line = json.dumps(asdict(entry))
                f.write(log_line + '\n')

    def get_recent_logs(self, limit: int = 100):
        """최근 로그 조회"""
        if not self._log_file.exists():
            return []

        with self._lock:
            with open(self._log_file, 'r') as f:
                lines = f.readlines()

        logs = []
        for line in lines[-limit:]:
            try:
                logs.append(json.loads(line.strip()))
            except:
                continue

        return logs


# 전역 싱글톤 인스턴스
_audit_logger = AuditLogger()


def get_audit_logger() -> AuditLogger:
    """감사 로거 인스턴스 반환"""
    return _audit_logger
