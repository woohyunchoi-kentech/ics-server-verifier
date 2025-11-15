"""서버 설정 파일"""
from pathlib import Path
from dataclasses import dataclass
import os

# 경로 설정
PROJECT_ROOT = Path(__file__).parent.parent
LOGS_DIR = PROJECT_ROOT / "logs"
LOGS_DIR.mkdir(exist_ok=True)

@dataclass
class ServerConfig:
    """서버 설정"""
    host: str = "0.0.0.0"
    port: int = 8085
    workers: int = os.cpu_count() or 4
    reload: bool = False
    log_level: str = "info"
    
@dataclass
class SecurityConfig:
    """보안 설정"""
    max_request_size: int = 10 * 1024  # 10KB (기본값, 대부분 알고리즘)
    ckks_max_request_size: int = 512 * 1024  # 512KB (CKKS 전용)
    request_timeout: int = 30  # seconds (기본값)
    ckks_request_timeout: int = 60  # seconds (CKKS 전용, 더 긴 처리시간)
    max_concurrent_requests: int = 1000
    rate_limit: int = 100  # requests per second

@dataclass  
class PerformanceConfig:
    """성능 및 확장성 설정 (100개 센서 지원)"""
    # 동시 요청 처리
    max_concurrent_ckks: int = 100  # 동시 CKKS 요청 수
    thread_pool_size: int = 50  # 스레드 풀 크기
    async_semaphore_limit: int = 100  # AsyncIO 세마포어 제한
    
    # 큐 관리
    request_queue_size: int = 500  # 요청 큐 최대 크기
    processing_timeout: int = 120  # 처리 타임아웃 (초)
    
    # 메모리 관리
    max_memory_mb: int = 8192  # 최대 메모리 사용량 (8GB)
    gc_interval: int = 100  # 가비지 컬렉션 간격 (요청 수)
    context_cache_size: int = 10  # 컨텍스트 캐시 크기
    
    # 모니터링
    metrics_update_interval: int = 5  # 메트릭 업데이트 간격 (초)
    health_check_interval: int = 30  # 헬스 체크 간격 (초)
    performance_log_interval: int = 60  # 성능 로그 간격 (초)

@dataclass
class CryptoConfig:
    """암호화 설정"""
    bulletproof_bit_length: int = 32
    hmac_key_length: int = 32
    ed25519_key_length: int = 32
    ckks_poly_modulus: int = 8192

# 센서 범위 정의 (100개 센서 확장성 지원)
SENSOR_RANGES = {
    # HAI 센서들 (DM 시리즈)
    'DM-PIT01': (0.0, 1.4),    # 압력 센서 #1 (bar)
    'DM-FIT01': (0.0, 100.0),  # 유량 센서 #1 (L/min)  
    'DM-TIT01': (20.0, 80.0),  # 온도 센서 #1 (°C)
    'DM-LIT01': (0.0, 50.0),   # 수위 센서 #1 (cm)
    'DM-VIT01': (0.0, 24.0),   # 전압 센서 #1 (V)
    
    # 추가 HAI 센서들 (확장용)
    'DM-PIT02': (0.0, 2.0),    # 고압 압력 센서
    'DM-FIT02': (0.0, 200.0),  # 고유량 센서
    'DM-TIT02': (-10.0, 120.0), # 광범위 온도 센서
    
    # 기존 SWaT/기타 센서들 (호환성)
    'P1_PIT01': (0.0, 1.4),    # HAI 압력 (구 명칭)
    'P1_FIT01': (0.0, 100.0),  # HAI 유량 (구 명칭)  
    'LIT101': (0.0, 1000.0),   # SWaT 수위
    
    # 기본 범위 (알 수 없는 센서용)
    'DEFAULT': (0.0, 100.0),   # 기본 센서 범위
}

# 로깅 설정
LOGGING_CONFIG = {
    'version': 1,
    'disable_existing_loggers': False,
    'handlers': {
        'console': {
            'class': 'logging.StreamHandler',
            'level': 'INFO',
        },
        'file': {
            'class': 'logging.FileHandler',
            'filename': str(LOGS_DIR / 'server.log'),
            'level': 'DEBUG',
        }
    },
    'root': {
        'level': 'INFO',
        'handlers': ['console', 'file']
    }
}