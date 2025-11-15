"""
센서 RAW 값 Reveal 저장소
========================

권한 있는 운영자가 특정 센서의 RAW 값을 조회할 수 있도록
센서 데이터를 안전하게 저장하는 시스템입니다.

특징:
- 메모리 기반 링 버퍼 (최근 N개 저장)
- 센서별, nonce별 빠른 검색
- Thread-safe 구현
- 선택적 SQLite 영구 저장 지원
"""

import time
import threading
from typing import Dict, List, Optional, Any
from collections import deque, defaultdict
from dataclasses import dataclass, asdict
from datetime import datetime
from loguru import logger

@dataclass
class SensorRevealData:
    """센서 Reveal 데이터"""
    sensor_id: str
    timestamp: float
    raw_value: float
    scaled_value: int
    commitment: str
    nonce: str
    verified: bool

    # 추가 메타데이터
    range_min: Optional[int] = None
    range_max: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        """딕셔너리로 변환"""
        data = asdict(self)
        data['ts'] = datetime.fromtimestamp(self.timestamp).isoformat() + 'Z'
        return data

    def to_reveal_response(self) -> Dict[str, Any]:
        """Reveal API 응답 형식으로 변환"""
        return {
            "ts": datetime.fromtimestamp(self.timestamp).isoformat() + 'Z',
            "raw_value": self.raw_value,
            "scaled_value": self.scaled_value,
            "commitment": self.commitment,
            "nonce": self.nonce,
            "verified": self.verified
        }


class RevealStorage:
    """센서 RAW 값 Reveal 저장소"""

    def __init__(self, max_entries_per_sensor: int = 1000):
        """
        Args:
            max_entries_per_sensor: 센서당 최대 저장 개수 (링 버퍼)
        """
        self.max_entries = max_entries_per_sensor

        # 센서별 데이터 저장 (링 버퍼)
        self._data_by_sensor: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=self.max_entries)
        )

        # nonce 인덱스 (빠른 검색용)
        self._data_by_nonce: Dict[str, SensorRevealData] = {}

        # Thread safety
        self._lock = threading.RLock()

        # 통계
        self._stats = {
            'total_stored': 0,
            'total_sensors': 0,
            'last_store_time': None
        }

        logger.info(f"RevealStorage initialized (max_entries_per_sensor={max_entries_per_sensor})")

    def store(self, data: SensorRevealData):
        """
        센서 데이터 저장

        Args:
            data: 저장할 센서 데이터
        """
        with self._lock:
            # 센서별 데이터에 추가 (자동으로 오래된 데이터 제거됨)
            self._data_by_sensor[data.sensor_id].append(data)

            # nonce 인덱스 업데이트
            nonce_key = f"{data.sensor_id}:{data.nonce}"
            self._data_by_nonce[nonce_key] = data

            # 통계 업데이트
            self._stats['total_stored'] += 1
            self._stats['total_sensors'] = len(self._data_by_sensor)
            self._stats['last_store_time'] = time.time()

            logger.debug(f"[REVEAL] Stored data for sensor={data.sensor_id}, nonce={data.nonce[:12]}...")

    def get_latest(self, sensor_id: str, limit: int = 20) -> List[SensorRevealData]:
        """
        최근 N개 데이터 조회

        Args:
            sensor_id: 센서 ID
            limit: 조회할 최대 개수

        Returns:
            최근 데이터 리스트 (최신순)
        """
        with self._lock:
            if sensor_id not in self._data_by_sensor:
                logger.warning(f"[REVEAL] Sensor {sensor_id} not found in storage")
                return []

            # deque에서 최근 limit개 가져오기 (최신순 정렬)
            data_list = list(self._data_by_sensor[sensor_id])
            data_list.reverse()  # 최신순으로 정렬

            result = data_list[:limit]
            logger.info(f"[REVEAL] Retrieved {len(result)} latest records for sensor={sensor_id}")
            return result

    def get_by_nonce(self, sensor_id: str, nonce: str) -> Optional[SensorRevealData]:
        """
        특정 nonce로 데이터 조회

        Args:
            sensor_id: 센서 ID
            nonce: Nonce 값

        Returns:
            해당 데이터 또는 None
        """
        with self._lock:
            nonce_key = f"{sensor_id}:{nonce}"
            data = self._data_by_nonce.get(nonce_key)

            if data:
                logger.info(f"[REVEAL] Retrieved data for sensor={sensor_id}, nonce={nonce[:12]}...")
            else:
                logger.warning(f"[REVEAL] Data not found for sensor={sensor_id}, nonce={nonce[:12]}...")

            return data

    def get_all_sensors(self) -> List[str]:
        """모든 센서 ID 목록 조회"""
        with self._lock:
            return list(self._data_by_sensor.keys())

    def get_stats(self) -> Dict[str, Any]:
        """저장소 통계 조회"""
        with self._lock:
            sensor_stats = {}
            for sensor_id, data_queue in self._data_by_sensor.items():
                sensor_stats[sensor_id] = {
                    'count': len(data_queue),
                    'max_capacity': self.max_entries
                }

            return {
                **self._stats,
                'sensors': sensor_stats,
                'total_nonce_index_entries': len(self._data_by_nonce)
            }

    def clear_sensor_data(self, sensor_id: str):
        """특정 센서 데이터 전체 삭제"""
        with self._lock:
            if sensor_id in self._data_by_sensor:
                # nonce 인덱스에서도 제거
                nonce_keys_to_remove = [
                    key for key in self._data_by_nonce.keys()
                    if key.startswith(f"{sensor_id}:")
                ]
                for key in nonce_keys_to_remove:
                    del self._data_by_nonce[key]

                # 센서 데이터 제거
                del self._data_by_sensor[sensor_id]

                self._stats['total_sensors'] = len(self._data_by_sensor)
                logger.info(f"[REVEAL] Cleared all data for sensor={sensor_id}")

    def clear_all(self):
        """모든 데이터 삭제"""
        with self._lock:
            self._data_by_sensor.clear()
            self._data_by_nonce.clear()
            self._stats['total_sensors'] = 0
            logger.info(f"[REVEAL] Cleared all stored data")


# 글로벌 인스턴스
_reveal_storage = None

def get_reveal_storage() -> RevealStorage:
    """글로벌 Reveal 저장소 인스턴스 가져오기"""
    global _reveal_storage
    if _reveal_storage is None:
        _reveal_storage = RevealStorage(max_entries_per_sensor=1000)
    return _reveal_storage
