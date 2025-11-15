"""
Nonce 재사용 방지 캐시 (5분 TTL)

센서별 nonce를 추적하여 재사용 공격을 차단합니다.
"""
import time
from typing import Dict, Tuple
from threading import Lock

class NonceCache:
    """
    Nonce 재사용 방지 캐시

    Key: (sensor_id, nonce)
    Value: timestamp
    TTL: 5분 (300초)
    """

    def __init__(self, ttl_seconds: int = 300):
        self._cache: Dict[Tuple[str, str], float] = {}
        self._lock = Lock()
        self.ttl_seconds = ttl_seconds

    def check_and_store(self, sensor_id: str, nonce: str) -> bool:
        """
        Nonce를 검사하고 저장합니다.

        Returns:
            True: 새로운 nonce (허용)
            False: 재사용된 nonce (거절)
        """
        now = time.time()
        key = (sensor_id, nonce)

        with self._lock:
            # 만료된 항목 정리
            self._cleanup(now)

            # 이미 사용된 nonce인지 확인
            if key in self._cache:
                return False  # 재사용 거절

            # 새로운 nonce 저장
            self._cache[key] = now
            return True  # 허용

    def _cleanup(self, now: float):
        """만료된 항목 제거"""
        expired_keys = [
            key for key, timestamp in self._cache.items()
            if now - timestamp > self.ttl_seconds
        ]
        for key in expired_keys:
            del self._cache[key]

    def size(self) -> int:
        """캐시 크기 반환"""
        with self._lock:
            return len(self._cache)

    def clear(self):
        """캐시 초기화"""
        with self._lock:
            self._cache.clear()


# 전역 인스턴스 (5분 TTL)
_nonce_cache = NonceCache(ttl_seconds=300)


def get_nonce_cache() -> NonceCache:
    """Nonce 캐시 인스턴스 반환"""
    return _nonce_cache
