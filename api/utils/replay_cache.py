"""
Replay Attack 방지를 위한 TTL 기반 Nonce 캐시
"""
import time
from typing import Tuple, Optional
from collections import OrderedDict
from threading import Lock
from loguru import logger


class ReplayCache:
    """
    TTL 기반 Nonce 캐시 (Thread-safe)

    키: (sensor, nonce) 튜플
    값: 타임스탬프

    TTL 만료된 엔트리는 자동으로 삭제됨
    """

    def __init__(self, ttl_seconds: int = 600, max_size: int = 10000):
        """
        Args:
            ttl_seconds: TTL (기본 10분)
            max_size: 최대 캐시 크기
        """
        self.ttl = ttl_seconds
        self.max_size = max_size
        self._cache: OrderedDict[Tuple[str, str], float] = OrderedDict()
        self._lock = Lock()
        logger.info(f"Replay cache initialized: TTL={ttl_seconds}s, max_size={max_size}")

    def _cleanup_expired(self):
        """만료된 엔트리 제거 (내부용, lock 필요)"""
        now = time.time()
        expired_keys = [
            key for key, timestamp in self._cache.items()
            if now - timestamp > self.ttl
        ]
        for key in expired_keys:
            del self._cache[key]

        if expired_keys:
            logger.debug(f"Cleaned up {len(expired_keys)} expired nonces")

    def is_seen(self, sensor: Optional[str], nonce: Optional[str]) -> bool:
        """
        Nonce가 이미 사용되었는지 확인

        Args:
            sensor: 센서 식별자
            nonce: Nonce 값

        Returns:
            True if already seen (replay attack), False otherwise
        """
        # sensor나 nonce가 없으면 replay check 불가능 (pass)
        if not sensor or not nonce:
            return False

        with self._lock:
            self._cleanup_expired()

            key = (sensor, nonce)
            if key in self._cache:
                logger.warning(f"Replay detected: sensor={sensor}, nonce={nonce}")
                return True

            return False

    def store(self, sensor: Optional[str], nonce: Optional[str]):
        """
        Nonce를 캐시에 저장

        Args:
            sensor: 센서 식별자
            nonce: Nonce 값
        """
        if not sensor or not nonce:
            return  # sensor/nonce 없으면 저장 불가

        with self._lock:
            self._cleanup_expired()

            key = (sensor, nonce)
            now = time.time()

            # LRU: 기존에 있으면 삭제 후 재추가 (맨 뒤로 이동)
            if key in self._cache:
                del self._cache[key]

            self._cache[key] = now

            # 최대 크기 초과 시 가장 오래된 항목 제거
            while len(self._cache) > self.max_size:
                self._cache.popitem(last=False)

            logger.debug(f"Nonce stored: sensor={sensor}, nonce={nonce[:16]}...")

    def get_stats(self) -> dict:
        """캐시 통계 반환"""
        with self._lock:
            return {
                "size": len(self._cache),
                "max_size": self.max_size,
                "ttl_seconds": self.ttl
            }


# Singleton 인스턴스
_replay_cache: Optional[ReplayCache] = None


def get_replay_cache() -> ReplayCache:
    """Replay cache singleton 인스턴스 반환"""
    global _replay_cache
    if _replay_cache is None:
        _replay_cache = ReplayCache()
    return _replay_cache
