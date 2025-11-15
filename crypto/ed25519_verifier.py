"""Ed25519 디지털 서명 검증 모듈"""
import time
from typing import Dict, Any, Optional
from dataclasses import dataclass
from loguru import logger

try:
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.hazmat.primitives import serialization
    from cryptography.exceptions import InvalidSignature
except ImportError:
    logger.error("cryptography library is required for Ed25519 verification")
    logger.error("Install with: pip install cryptography")
    raise ImportError("cryptography is required for Ed25519 verification. Install with: pip install cryptography")


@dataclass
class Ed25519Result:
    """Ed25519 서명 검증 결과"""
    verified: bool
    processing_time_ms: float
    public_key_format: str
    error_message: Optional[str] = None
    signature_length: Optional[int] = None
    message_length: Optional[int] = None


class Ed25519Verifier:
    """Ed25519 디지털 서명 검증기"""
    
    def __init__(self):
        """초기화"""
        self.name = "Ed25519 Verifier"
        self.signature_length = 64  # Ed25519 서명은 항상 64바이트
        self.public_key_length = 32  # Ed25519 공개키는 항상 32바이트
        
        logger.info("Ed25519 verifier initialized")
    
    def _format_sensor_message(self, 
                              sensor_value: float, 
                              timestamp: int, 
                              sensor_id: Optional[str] = None,
                              additional_data: Optional[str] = None) -> bytes:
        """센서 데이터를 서명 검증용 메시지로 포맷 (클라이언트와 동일한 형식)"""
        from datetime import datetime
        
        # Unix timestamp를 ISO 형식으로 변환
        timestamp_iso = datetime.fromtimestamp(timestamp).isoformat()
        
        # 클라이언트와 동일한 형식: f"{sensor_value:.6f}||{timestamp_iso}"
        message = f"{sensor_value:.6f}||{timestamp_iso}"
        return message.encode('utf-8')
    
    def _parse_public_key(self, public_key: str) -> ed25519.Ed25519PublicKey:
        """공개키 문자열을 Ed25519PublicKey 객체로 변환"""
        try:
            # Hex string에서 바이트로 변환
            if public_key.startswith("0x"):
                public_key = public_key[2:]
            
            public_key_bytes = bytes.fromhex(public_key)
            
            if len(public_key_bytes) != self.public_key_length:
                raise ValueError(f"Invalid public key length: expected {self.public_key_length}, got {len(public_key_bytes)}")
            
            # Ed25519 공개키 객체 생성
            return ed25519.Ed25519PublicKey.from_public_bytes(public_key_bytes)
            
        except ValueError as e:
            logger.error(f"Failed to parse Ed25519 public key: {e}")
            raise ValueError(f"Invalid Ed25519 public key format: {e}")
        except Exception as e:
            logger.error(f"Unexpected error parsing public key: {e}")
            raise ValueError(f"Failed to parse public key: {e}")
    
    def _parse_signature(self, signature: str) -> bytes:
        """서명 문자열을 바이트로 변환"""
        try:
            # Hex string에서 바이트로 변환
            if signature.startswith("0x"):
                signature = signature[2:]
            
            signature_bytes = bytes.fromhex(signature)
            
            if len(signature_bytes) != self.signature_length:
                raise ValueError(f"Invalid signature length: expected {self.signature_length}, got {len(signature_bytes)}")
            
            return signature_bytes
            
        except ValueError as e:
            logger.error(f"Failed to parse Ed25519 signature: {e}")
            raise ValueError(f"Invalid Ed25519 signature format: {e}")
    
    def verify_signature(self, 
                        sensor_value: float,
                        timestamp: int, 
                        signature: str,
                        public_key: str,
                        sensor_id: Optional[str] = None,
                        additional_data: Optional[str] = None) -> Ed25519Result:
        """
        센서 데이터 Ed25519 서명 검증
        
        Args:
            sensor_value: 센서 값
            timestamp: 타임스탬프
            signature: Ed25519 서명 (hex string)
            public_key: Ed25519 공개키 (hex string)
            sensor_id: 센서 ID (선택사항)
            additional_data: 추가 데이터 (선택사항)
            
        Returns:
            Ed25519Result: 검증 결과
        """
        start_time = time.perf_counter()
        
        try:
            # 입력 검증
            if not signature:
                return Ed25519Result(
                    verified=False,
                    processing_time_ms=0.0,
                    public_key_format="unknown",
                    error_message="Missing signature"
                )
            
            if not public_key:
                return Ed25519Result(
                    verified=False,
                    processing_time_ms=0.0,
                    public_key_format="unknown",
                    error_message="Missing public key"
                )
            
            # 타임스탬프 유효성 검사 (현재 시간 기준 ±10분)
            current_time = int(time.time())
            time_diff = abs(current_time - timestamp)
            
            if time_diff > 600:  # 10분
                logger.warning(f"Timestamp significantly different from current time: {time_diff} seconds")
                # 시간 차이가 크더라도 서명 검증은 수행
            
            # 공개키 파싱
            public_key_obj = self._parse_public_key(public_key)
            
            # 서명 파싱
            signature_bytes = self._parse_signature(signature)
            
            # 검증할 메시지 생성
            message = self._format_sensor_message(sensor_value, timestamp, sensor_id, additional_data)
            
            # Ed25519 서명 검증
            try:
                public_key_obj.verify(signature_bytes, message)
                verified = True
                error_message = None
            except InvalidSignature:
                verified = False
                error_message = "Invalid signature"
                logger.debug(f"Ed25519 signature verification failed for sensor_id={sensor_id}")
            
            processing_time = (time.perf_counter() - start_time) * 1000
            
            # 로깅 (민감한 정보 제외)
            if verified:
                logger.debug(f"Ed25519 verification successful for sensor_id={sensor_id}, timestamp={timestamp}")
            else:
                logger.warning(f"Ed25519 verification failed for sensor_id={sensor_id}, timestamp={timestamp}")
            
            return Ed25519Result(
                verified=verified,
                processing_time_ms=processing_time,
                public_key_format="hex",
                error_message=error_message,
                signature_length=len(signature_bytes),
                message_length=len(message)
            )
            
        except ValueError as e:
            processing_time = (time.perf_counter() - start_time) * 1000
            return Ed25519Result(
                verified=False,
                processing_time_ms=processing_time,
                public_key_format="invalid",
                error_message=str(e)
            )
        except Exception as e:
            processing_time = (time.perf_counter() - start_time) * 1000
            logger.error(f"Ed25519 verification unexpected error: {e}")
            return Ed25519Result(
                verified=False,
                processing_time_ms=processing_time,
                public_key_format="unknown",
                error_message=f"Verification error: {e}"
            )
    
    def verify_message_signature(self, 
                                message: bytes,
                                signature: str, 
                                public_key: str) -> Ed25519Result:
        """
        일반 메시지 Ed25519 서명 검증
        
        Args:
            message: 원본 메시지
            signature: Ed25519 서명 (hex string)
            public_key: Ed25519 공개키 (hex string)
            
        Returns:
            Ed25519Result: 검증 결과
        """
        start_time = time.perf_counter()
        
        try:
            if not signature:
                return Ed25519Result(
                    verified=False,
                    processing_time_ms=0.0,
                    public_key_format="unknown",
                    error_message="Missing signature"
                )
            
            if not public_key:
                return Ed25519Result(
                    verified=False,
                    processing_time_ms=0.0,
                    public_key_format="unknown",
                    error_message="Missing public key"
                )
            
            # 공개키 파싱
            public_key_obj = self._parse_public_key(public_key)
            
            # 서명 파싱
            signature_bytes = self._parse_signature(signature)
            
            # Ed25519 서명 검증
            try:
                public_key_obj.verify(signature_bytes, message)
                verified = True
                error_message = None
            except InvalidSignature:
                verified = False
                error_message = "Invalid signature"
                logger.debug("Ed25519 message signature verification failed")
            
            processing_time = (time.perf_counter() - start_time) * 1000
            
            logger.debug(f"Ed25519 message verification: {'success' if verified else 'failed'}")
            
            return Ed25519Result(
                verified=verified,
                processing_time_ms=processing_time,
                public_key_format="hex",
                error_message=error_message,
                signature_length=len(signature_bytes),
                message_length=len(message)
            )
            
        except ValueError as e:
            processing_time = (time.perf_counter() - start_time) * 1000
            return Ed25519Result(
                verified=False,
                processing_time_ms=processing_time,
                public_key_format="invalid",
                error_message=str(e)
            )
        except Exception as e:
            processing_time = (time.perf_counter() - start_time) * 1000
            logger.error(f"Ed25519 message verification unexpected error: {e}")
            return Ed25519Result(
                verified=False,
                processing_time_ms=processing_time,
                public_key_format="unknown",
                error_message=f"Verification error: {e}"
            )
    
    def generate_keypair(self) -> Dict[str, str]:
        """
        Ed25519 키쌍 생성 (테스트/개발용)
        
        Returns:
            Dict[str, str]: private_key와 public_key (hex 형식)
        """
        try:
            # 개인키 생성
            private_key = ed25519.Ed25519PrivateKey.generate()
            
            # 공개키 추출
            public_key = private_key.public_key()
            
            # 바이너리 형태로 직렬화
            private_key_bytes = private_key.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption()
            )
            
            public_key_bytes = public_key.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw
            )
            
            return {
                "private_key": private_key_bytes.hex(),
                "public_key": public_key_bytes.hex()
            }
            
        except Exception as e:
            logger.error(f"Failed to generate Ed25519 keypair: {e}")
            raise RuntimeError(f"Keypair generation failed: {e}")
    
    def benchmark_performance(self, iterations: int = 1000) -> Dict[str, Any]:
        """성능 벤치마크"""
        # 테스트용 키쌍 생성
        keypair = self.generate_keypair()
        public_key = keypair["public_key"]
        
        test_value = 42.5
        test_timestamp = int(time.time())
        test_sensor_id = "BENCHMARK_SENSOR"
        
        # 테스트용 서명 생성 (실제 환경에서는 센서가 서명 생성)
        private_key_obj = ed25519.Ed25519PrivateKey.from_private_bytes(
            bytes.fromhex(keypair["private_key"])
        )
        
        message = self._format_sensor_message(test_value, test_timestamp, test_sensor_id)
        signature = private_key_obj.sign(message).hex()
        
        # 검증 벤치마크
        start_time = time.perf_counter()
        success_count = 0
        
        for _ in range(iterations):
            result = self.verify_signature(test_value, test_timestamp, signature, public_key, test_sensor_id)
            if result.verified:
                success_count += 1
        
        total_time = (time.perf_counter() - start_time) * 1000
        
        results = {
            "iterations": iterations,
            "success_count": success_count,
            "success_rate": success_count / iterations,
            "total_time_ms": total_time,
            "avg_time_ms": total_time / iterations,
            "throughput_ops_per_sec": iterations * 1000 / total_time,
            "signature_length": self.signature_length,
            "public_key_length": self.public_key_length
        }
        
        logger.info(f"Ed25519 benchmark results: {results}")
        return results
    
    def get_algorithm_info(self) -> Dict[str, Any]:
        """알고리즘 정보 반환"""
        return {
            "algorithm": "Ed25519",
            "curve": "Curve25519",
            "signature_length_bytes": self.signature_length,
            "public_key_length_bytes": self.public_key_length,
            "private_key_length_bytes": 32,
            "security_level_bits": 128,
            "hash_function": "SHA-512 (internal)",
            "deterministic": True,
            "quantum_resistant": False,
            "description": "EdDSA signature scheme using Curve25519"
        }
    
    def validate_public_key_format(self, public_key: str) -> Dict[str, Any]:
        """공개키 형식 검증"""
        try:
            # 기본 형식 검사
            if public_key.startswith("0x"):
                hex_key = public_key[2:]
            else:
                hex_key = public_key
            
            # Hex 형식 검증
            key_bytes = bytes.fromhex(hex_key)
            
            # 길이 검증
            valid_length = len(key_bytes) == self.public_key_length
            
            # Ed25519 공개키로 파싱 시도
            try:
                ed25519.Ed25519PublicKey.from_public_bytes(key_bytes)
                valid_key = True
            except:
                valid_key = False
            
            return {
                "valid_format": True,
                "valid_length": valid_length,
                "valid_key": valid_key,
                "length_bytes": len(key_bytes),
                "expected_length": self.public_key_length,
                "format": "hex"
            }
            
        except ValueError:
            return {
                "valid_format": False,
                "valid_length": False,
                "valid_key": False,
                "length_bytes": 0,
                "expected_length": self.public_key_length,
                "format": "invalid"
            }
    
    def __str__(self) -> str:
        return f"Ed25519Verifier(signature_length={self.signature_length}, public_key_length={self.public_key_length})"