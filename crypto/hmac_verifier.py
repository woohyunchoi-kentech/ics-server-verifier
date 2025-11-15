"""HMAC 메시지 인증 코드 검증 모듈"""
import time
import hmac
import hashlib
import os
from typing import Dict, Any, Optional
from dataclasses import dataclass
from loguru import logger


@dataclass
class HMACResult:
    """HMAC 검증 결과"""
    verified: bool
    processing_time_ms: float
    mac_algorithm: str
    error_message: Optional[str] = None
    key_length: Optional[int] = None


class HMACVerifier:
    """HMAC 메시지 인증 코드 검증기"""
    
    def __init__(self, secret_key: Optional[bytes] = None, algorithm: str = "sha256"):
        """
        초기화
        
        Args:
            secret_key: HMAC 비밀키 (없으면 환경변수에서 로드)
            algorithm: 해시 알고리즘 (sha256, sha384, sha512)
        """
        self.name = "HMAC Verifier"
        self.algorithm = algorithm.lower()
        
        # 지원하는 해시 알고리즘 확인
        supported_algorithms = {
            "sha256": hashlib.sha256,
            "sha384": hashlib.sha384,
            "sha512": hashlib.sha512,
            "sha1": hashlib.sha1,  # 레거시 지원 (권장하지 않음)
        }
        
        if self.algorithm not in supported_algorithms:
            raise ValueError(f"Unsupported algorithm: {algorithm}")
        
        self.hash_func = supported_algorithms[self.algorithm]
        
        # 비밀키 설정
        self.secret_key = self._load_secret_key(secret_key)
        
        # 보안 검사
        if len(self.secret_key) < 16:
            logger.warning("HMAC key length is less than 16 bytes, security may be compromised")
        
        logger.info(f"HMAC verifier initialized with {self.algorithm}, key length: {len(self.secret_key)} bytes")
    
    def _load_secret_key(self, provided_key: Optional[bytes]) -> bytes:
        """비밀키 로드 (환경변수 또는 제공된 키)"""
        if provided_key:
            return provided_key
        
        # 환경변수에서 키 로드
        key_hex = os.getenv("HMAC_SECRET_KEY")
        if key_hex:
            try:
                return bytes.fromhex(key_hex)
            except ValueError:
                logger.error("Invalid hex format in HMAC_SECRET_KEY environment variable")
                raise ValueError("HMAC_SECRET_KEY must be a valid hex string")
        
        # 환경변수에서 문자열 키 로드
        key_string = os.getenv("HMAC_SECRET_KEY_STRING")
        if key_string:
            return key_string.encode('utf-8')
        
        # 기본 키 (프로덕션에서는 절대 사용하면 안됨)
        logger.warning("Using default HMAC key - INSECURE for production!")
        logger.warning("Set HMAC_SECRET_KEY (hex) or HMAC_SECRET_KEY_STRING environment variable")
        return b"default-insecure-key-change-in-production"
    
    def _format_sensor_data(self, sensor_value: float, timestamp: int, sensor_id: Optional[str] = None) -> bytes:
        """센서 데이터를 HMAC 계산용 형식으로 변환"""
        # 센서 데이터 표준 형식: sensor_id|timestamp|value
        if sensor_id:
            data_string = f"{sensor_id}|{timestamp}|{sensor_value:.6f}"
        else:
            data_string = f"{timestamp}|{sensor_value:.6f}"
        
        return data_string.encode('utf-8')
    
    def generate_mac(self, sensor_value: float, timestamp: int, sensor_id: Optional[str] = None) -> str:
        """
        센서 데이터에 대한 HMAC 생성
        
        Args:
            sensor_value: 센서 값
            timestamp: 타임스탬프
            sensor_id: 센서 ID (선택사항)
            
        Returns:
            str: 생성된 HMAC (hex string)
        """
        message = self._format_sensor_data(sensor_value, timestamp, sensor_id)
        mac = hmac.new(self.secret_key, message, self.hash_func)
        return mac.hexdigest()
    
    def verify_mac(self, 
                   sensor_value: float, 
                   timestamp: int, 
                   received_mac: str,
                   sensor_id: Optional[str] = None) -> HMACResult:
        """
        센서 데이터 HMAC 검증
        
        Args:
            sensor_value: 센서 값
            timestamp: 타임스탬프
            received_mac: 수신된 HMAC
            sensor_id: 센서 ID (선택사항)
            
        Returns:
            HMACResult: 검증 결과
        """
        start_time = time.perf_counter()
        
        try:
            # 입력 검증
            if not received_mac:
                return HMACResult(
                    verified=False,
                    processing_time_ms=0.0,
                    mac_algorithm=self.algorithm,
                    error_message="Missing HMAC value"
                )
            
            # 타임스탬프 유효성 검사 (현재 시간 기준 ±5분)
            current_time = int(time.time())
            time_diff = abs(current_time - timestamp)
            
            if time_diff > 300:  # 5분
                logger.warning(f"Timestamp too old/future: {time_diff} seconds difference")
                # 시간 차이가 크더라도 HMAC 검증은 수행 (타이밍 공격 방지)
            
            # 예상 HMAC 계산
            expected_mac = self.generate_mac(sensor_value, timestamp, sensor_id)
            
            # 타이밍 공격 방지를 위한 상수 시간 비교
            verified = hmac.compare_digest(expected_mac, received_mac.lower())
            
            processing_time = (time.perf_counter() - start_time) * 1000
            
            # 로깅 (민감한 정보는 제외)
            if verified:
                logger.debug(f"HMAC verification successful for sensor_id={sensor_id}, timestamp={timestamp}")
            else:
                logger.warning(f"HMAC verification failed for sensor_id={sensor_id}, timestamp={timestamp}")
            
            return HMACResult(
                verified=verified,
                processing_time_ms=processing_time,
                mac_algorithm=self.algorithm,
                key_length=len(self.secret_key)
            )
            
        except Exception as e:
            processing_time = (time.perf_counter() - start_time) * 1000
            logger.error(f"HMAC verification error: {e}")
            
            return HMACResult(
                verified=False,
                processing_time_ms=processing_time,
                mac_algorithm=self.algorithm,
                error_message=str(e)
            )
    
    def verify_message_mac(self, message: bytes, received_mac: str) -> HMACResult:
        """
        일반 메시지 HMAC 검증
        
        Args:
            message: 원본 메시지
            received_mac: 수신된 HMAC
            
        Returns:
            HMACResult: 검증 결과
        """
        start_time = time.perf_counter()
        
        try:
            if not received_mac:
                return HMACResult(
                    verified=False,
                    processing_time_ms=0.0,
                    mac_algorithm=self.algorithm,
                    error_message="Missing HMAC value"
                )
            
            # HMAC 계산
            mac = hmac.new(self.secret_key, message, self.hash_func)
            expected_mac = mac.hexdigest()
            
            # 타이밍 공격 방지를 위한 상수 시간 비교
            verified = hmac.compare_digest(expected_mac, received_mac.lower())
            
            processing_time = (time.perf_counter() - start_time) * 1000
            
            logger.debug(f"Message HMAC verification: {'success' if verified else 'failed'}")
            
            return HMACResult(
                verified=verified,
                processing_time_ms=processing_time,
                mac_algorithm=self.algorithm,
                key_length=len(self.secret_key)
            )
            
        except Exception as e:
            processing_time = (time.perf_counter() - start_time) * 1000
            logger.error(f"Message HMAC verification error: {e}")
            
            return HMACResult(
                verified=False,
                processing_time_ms=processing_time,
                mac_algorithm=self.algorithm,
                error_message=str(e)
            )
    
    def get_mac_length(self) -> int:
        """HMAC 길이 반환 (바이트)"""
        mac_lengths = {
            "sha1": 20,
            "sha256": 32,
            "sha384": 48,
            "sha512": 64
        }
        return mac_lengths.get(self.algorithm, 32)
    
    def rotate_key(self, new_key: bytes) -> None:
        """비밀키 교체 (키 순환)"""
        if len(new_key) < 16:
            raise ValueError("New key must be at least 16 bytes")
        
        old_key_length = len(self.secret_key)
        self.secret_key = new_key
        
        logger.info(f"HMAC key rotated: {old_key_length} -> {len(new_key)} bytes")
    
    def benchmark_performance(self, iterations: int = 1000) -> Dict[str, float]:
        """성능 벤치마크"""
        test_value = 25.5
        test_timestamp = int(time.time())
        test_sensor_id = "TEST_SENSOR_01"
        
        # HMAC 생성 벤치마크
        start_time = time.perf_counter()
        for _ in range(iterations):
            self.generate_mac(test_value, test_timestamp, test_sensor_id)
        generation_time = (time.perf_counter() - start_time) * 1000
        
        # HMAC 검증 벤치마크
        test_mac = self.generate_mac(test_value, test_timestamp, test_sensor_id)
        start_time = time.perf_counter()
        for _ in range(iterations):
            self.verify_mac(test_value, test_timestamp, test_mac, test_sensor_id)
        verification_time = (time.perf_counter() - start_time) * 1000
        
        results = {
            "iterations": iterations,
            "generation_avg_ms": generation_time / iterations,
            "verification_avg_ms": verification_time / iterations,
            "generation_total_ms": generation_time,
            "verification_total_ms": verification_time,
            "throughput_ops_per_sec": iterations * 1000 / verification_time
        }
        
        logger.info(f"HMAC benchmark results: {results}")
        return results
    
    def validate_key_strength(self) -> Dict[str, Any]:
        """키 강도 검증"""
        key_length = len(self.secret_key)
        
        # 키 강도 평가
        if key_length >= 32:
            strength = "strong"
        elif key_length >= 16:
            strength = "moderate"
        else:
            strength = "weak"
        
        # 엔트로피 추정 (간단한 방법)
        unique_bytes = len(set(self.secret_key))
        entropy_ratio = unique_bytes / 256.0
        
        return {
            "key_length_bytes": key_length,
            "key_length_bits": key_length * 8,
            "strength": strength,
            "unique_bytes": unique_bytes,
            "entropy_ratio": entropy_ratio,
            "recommended_min_length": 32,
            "algorithm": self.algorithm
        }
    
    def __str__(self) -> str:
        return f"HMACVerifier(algorithm={self.algorithm}, key_length={len(self.secret_key)})"