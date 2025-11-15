"""CKKS 동형암호 검증 모듈"""
import time
from typing import Dict, Any, Optional, List
from dataclasses import dataclass
from loguru import logger

try:
    import tenseal as ts
    import numpy as np
except ImportError:
    logger.error("TenSEAL library is required for CKKS verification")
    logger.error("Install with: pip install tenseal")
    raise ImportError("TenSEAL is required for CKKS verification. Install with: pip install tenseal")


@dataclass
class CKKSResult:
    """CKKS 복호화 결과"""
    success: bool
    processing_time_ms: float
    decrypted_value: Optional[float]
    encrypted_size_bytes: Optional[int] = None
    error_message: Optional[str] = None


class CKKSContextManager:
    """CKKS 컨텍스트 관리 클래스 (진짜 싱글톤 패턴 - 전역 고정 시간)"""
    
    _instance = None
    _initialized = False
    _creation_timestamp = 1735221490.896  # 고정된 registered_at 시간 (2024-12-26 11:14:50.896)
    
    def __new__(cls):
        if cls._instance is None:
            cls._instance = super(CKKSContextManager, cls).__new__(cls)
        return cls._instance
    
    def __init__(self):
        # 이미 초기화된 경우 재사용
        if CKKSContextManager._initialized:
            logger.debug("CKKSContextManager already initialized, reusing existing instance")
            return
            
        self._contexts = {}  # context_id -> ts.Context
        self._context_info = {}  # context_id -> metadata
        self._initialize_default_contexts()
        CKKSContextManager._initialized = True
        logger.success(f"CKKSContextManager initialized as TRUE SINGLETON at fixed timestamp: {self._creation_timestamp}")
    
    def _initialize_default_contexts(self):
        """기본 컨텍스트들 초기화"""
        # 시드 고정으로 모든 워커에서 동일한 컨텍스트 생성
        import random
        import numpy as np
        
        # 고정된 시드로 랜덤 상태 초기화
        fixed_seed = 42
        random.seed(fixed_seed)
        np.random.seed(fixed_seed)
        
        # 표준 컨텍스트 (고정밀도)
        self.register_context(
            context_id="standard",
            poly_modulus_degree=8192,
            coeff_mod_bit_sizes=[60, 40, 40, 60],
            scale=2**40,
            description="High precision CKKS context for accurate computations"
        )
        
        # 경량 컨텍스트 (센서 호환) - 더 안정적인 파라미터
        random.seed(fixed_seed)  # 컨텍스트별로 시드 재설정
        np.random.seed(fixed_seed)
        self.register_context(
            context_id="lightweight", 
            poly_modulus_degree=8192,  # 더 높은 정밀도
            coeff_mod_bit_sizes=[60, 40, 40, 60],  # 더 안정적인 계수
            scale=2**40,  # 스케일 통일: 2^40 (1,099,511,627,776)
            description="High-precision sensor-compatible CKKS context"
        )
        
        # ICS 센서 전용 컨텍스트 - 고정밀도
        self.register_context(
            context_id="ics_sensor",
            poly_modulus_degree=8192,  # 고정밀도
            coeff_mod_bit_sizes=[60, 40, 40, 60],  # 안정적인 계수
            scale=2**40,  # 스케일 통일: 2^40
            description="High-precision ICS sensor CKKS context"
        )
    
    def register_context(self, context_id: str, poly_modulus_degree: int, 
                        coeff_mod_bit_sizes: List[int], scale: float, 
                        description: str = ""):
        """새 컨텍스트 등록 (기존 컨텍스트 재사용)"""
        # 이미 등록된 컨텍스트가 있으면 재사용
        if context_id in self._contexts:
            logger.debug(f"CKKS context '{context_id}' already exists, reusing...")
            return
            
        try:
            context = ts.context(
                ts.SCHEME_TYPE.CKKS,
                poly_modulus_degree=poly_modulus_degree,
                coeff_mod_bit_sizes=coeff_mod_bit_sizes
            )
            context.global_scale = scale
            context.generate_galois_keys()
            
            self._contexts[context_id] = context
            self._context_info[context_id] = {
                "poly_modulus_degree": poly_modulus_degree,
                "coeff_mod_bit_sizes": coeff_mod_bit_sizes,
                "scale": scale,
                "description": description,
                "registered_at": self._creation_timestamp  # 모든 컨텍스트에 고정된 시간 사용
            }
            
            logger.info(f"CKKS context '{context_id}' registered: {poly_modulus_degree}-degree, scale=2^{int(scale.bit_length()-1)}")
            
        except Exception as e:
            logger.error(f"Failed to register context '{context_id}': {e}")
            raise
    
    def get_context(self, context_id: str) -> ts.Context:
        """컨텍스트 ID로 컨텍스트 조회"""
        if context_id not in self._contexts:
            raise ValueError(f"Context '{context_id}' not found")
        return self._contexts[context_id]
    
    def list_contexts(self) -> Dict[str, Dict[str, Any]]:
        """등록된 컨텍스트 목록 반환"""
        return self._context_info.copy()
    
    def get_context_for_export(self, context_id: str) -> str:
        """컨텍스트를 hex string으로 내보내기 (테스트용)"""
        context = self.get_context(context_id)
        return context.serialize().hex()


class CKKSVerifier:
    """CKKS 동형암호 복호화기"""
    
    def __init__(self, 
                 poly_modulus_degree: int = 8192,
                 coeff_mod_bit_sizes: List[int] = None,
                 scale: float = 2**40):
        """
        초기화
        
        Args:
            poly_modulus_degree: 다항식 차수 (8192, 16384, 32768)
            coeff_mod_bit_sizes: 계수 모듈러스 비트 크기 리스트
            scale: CKKS 스케일 팩터
        """
        self.name = "CKKS Verifier"
        self.poly_modulus_degree = poly_modulus_degree
        self.scale = scale
        
        # 파일 기반 Context Manager로 교체 (키 일관성 보장)
        try:
            from crypto.ckks_key_manager import CKKSKeyManager
            # 기존 메모리 기반 컨텍스트 대신 파일 기반 사용
            master_context = CKKSKeyManager.load_master_context()
            
            # 기존 구조 유지하면서 파일 기반 키로 교체
            GLOBAL_CONTEXT_MANAGER._contexts['lightweight'] = master_context
            GLOBAL_CONTEXT_MANAGER._contexts['standard'] = master_context
            GLOBAL_CONTEXT_MANAGER._contexts['ics_sensor'] = master_context
            
            logger.success("✅ 모든 컨텍스트를 파일 기반 마스터 키로 교체 완료")
            
        except Exception as e:
            logger.warning(f"파일 기반 키 로드 실패, 기존 방식 사용: {e}")
        
        self.context_manager = GLOBAL_CONTEXT_MANAGER
        
        # 기본 coeff_mod_bit_sizes 설정
        if coeff_mod_bit_sizes is None:
            if poly_modulus_degree == 8192:
                self.coeff_mod_bit_sizes = [60, 40, 40, 60]
            elif poly_modulus_degree == 16384:
                self.coeff_mod_bit_sizes = [60, 40, 40, 40, 40, 60]
            else:
                self.coeff_mod_bit_sizes = [60, 40, 40, 60]
        else:
            self.coeff_mod_bit_sizes = coeff_mod_bit_sizes
        
        logger.info(f"CKKS verifier initialized with poly_modulus_degree={poly_modulus_degree}, scale=2^{int(np.log2(scale))}")
    
    def _decode_data(self, data: str) -> bytes:
        """데이터 형식을 자동 감지하여 bytes로 변환 (Base64/Hex 지원)"""
        try:
            # 1. Hex 형식 체크 및 변환 (0x 접두사)
            if data.startswith("0x"):
                return bytes.fromhex(data[2:])
            
            # 2. 먼저 Base64 형식으로 시도 (더 관대한 접근)
            try:
                import base64
                decoded = base64.b64decode(data, validate=True)
                logger.debug(f"Data decoded as Base64: {len(decoded)} bytes")
                return decoded
            except Exception:
                pass
            
            # 3. 순수 Hex 문자열 체크 (Base64 실패 후)
            try:
                if len(data) % 2 == 0 and all(c in '0123456789abcdefABCDEF' for c in data):
                    decoded = bytes.fromhex(data)
                    logger.debug(f"Data decoded as Hex: {len(decoded)} bytes")
                    return decoded
            except ValueError:
                pass
            
            # 4. 평문 텍스트로 시도 (임시 지원)
            try:
                if data.startswith(("shared", "lightweight")):
                    decoded = data.encode('utf-8')
                    logger.debug(f"Data decoded as plain text: {len(decoded)} bytes")
                    return decoded
            except Exception:
                pass
            
            # 5. 모든 형식 실패 시 오류
            raise ValueError(f"Unsupported data format. Expected hex or base64, got: {data[:50]}...")
            
        except Exception as e:
            logger.error(f"Failed to decode data: {e}")
            raise ValueError(f"Data decoding failed: {e}")
    
    def _create_context_from_data(self, context_data: str) -> ts.Context:
        """직렬화된 컨텍스트 데이터로부터 복호화 컨텍스트 생성 (Base64/Hex 지원)"""
        try:
            # 센서가 context ID를 보내는 경우 사전 정의된 context 사용
            if context_data in ["shared", "lightweight", "standard", "ics_sensor"]:
                logger.info(f"Using predefined context for ID: {context_data}")
                return self._get_predefined_context(context_data)
            
            # 데이터 형식 자동 감지 및 변환
            context_bytes = self._decode_data(context_data)
            
            # TenSEAL 컨텍스트 역직렬화
            context = ts.context_from(context_bytes)
            
            return context
            
        except Exception as e:
            logger.error(f"Failed to create CKKS context from data: {e}")
            raise RuntimeError(f"Context creation failed: {e}")
    
    def _get_predefined_context(self, context_id: str) -> ts.Context:
        """사전 정의된 context ID로 TenSEAL context 생성"""
        try:
            if context_id in ["shared", "lightweight"]:
                # 경량 CKKS context 생성
                context = ts.context(
                    ts.SCHEME_TYPE.CKKS,
                    poly_modulus_degree=8192,
                    coeff_mod_bit_sizes=[60, 40, 40, 60]
                )
                context.global_scale = 2**40
                context.generate_galois_keys()
                logger.info(f"Created lightweight CKKS context for ID: {context_id}")
                return context
            
            elif context_id in ["standard", "ics_sensor"]:
                # ICS 센서용 경량 CKKS context 생성 (공개키와 동일한 파라미터)
                context = ts.context(
                    ts.SCHEME_TYPE.CKKS,
                    poly_modulus_degree=8192,
                    coeff_mod_bit_sizes=[60, 40, 40, 60]
                )
                context.global_scale = 2**40
                context.generate_galois_keys()
                logger.info(f"Created ICS sensor compatible CKKS context for ID: {context_id}")
                return context
            
            else:
                raise ValueError(f"Unknown context ID: {context_id}")
                
        except Exception as e:
            logger.error(f"Failed to create predefined context for ID {context_id}: {e}")
            raise RuntimeError(f"Predefined context creation failed: {e}")
    
    def decrypt_value_by_id(self, encrypted_data: str, context_id: str) -> CKKSResult:
        """
        Context ID를 사용한 암호화된 값 복호화 (효율적 방식)
        
        Args:
            encrypted_data: CKKS 암호화된 데이터 (hex string)
            context_id: 사전 등록된 컨텍스트 ID ("standard", "lightweight", "ics_sensor")
            
        Returns:
            CKKSResult: 복호화 결과
        """
        start_time = time.perf_counter()
        
        try:
            # 입력 검증
            if not encrypted_data:
                return CKKSResult(
                    success=False,
                    processing_time_ms=0.0,
                    decrypted_value=None,
                    error_message="Missing encrypted data"
                )
            
            if not context_id:
                return CKKSResult(
                    success=False,
                    processing_time_ms=0.0,
                    decrypted_value=None,
                    error_message="Missing context_id"
                )
            
            # 컨텍스트 조회 (메모리에서 직접 가져옴)
            try:
                ckks_context = self.context_manager.get_context(context_id)
                logger.debug(f"Using context '{context_id}' for decryption")
            except ValueError as e:
                processing_time = (time.perf_counter() - start_time) * 1000
                return CKKSResult(
                    success=False,
                    processing_time_ms=processing_time,
                    decrypted_value=None,
                    error_message=f"Invalid context_id '{context_id}': {e}"
                )
            
            # 암호화된 데이터 파싱 - 컨텍스트 고정
            try:
                # 자동 형식 감지로 bytes 변환
                encrypted_bytes = self._decode_data(encrypted_data)
                
                # 지정된 컨텍스트로만 복호화 (컨텍스트 변경 금지)
                try:
                    encrypted_vector = ts.ckks_vector_from(ckks_context, encrypted_bytes)
                    logger.debug(f"Successfully created vector with context '{context_id}'")
                except Exception as parse_error:
                    logger.error(f"Failed to parse with context '{context_id}': {parse_error}")
                    # 컨텍스트 변경 없이 실패
                    raise parse_error
                
            except Exception as e:
                processing_time = (time.perf_counter() - start_time) * 1000
                error_details = str(e)
                
                # 구체적인 오류 분석 제공
                if "failed to parse" in error_details.lower():
                    error_message = f"CKKS stream parsing failed - possible context mismatch. Available contexts: {list(self.context_manager._contexts.keys())}. Error: {e}"
                elif "invalid" in error_details.lower():
                    error_message = f"Invalid CKKS data format. Error: {e}"
                else:
                    error_message = f"Failed to parse encrypted data: {e}"
                    
                logger.warning(f"CKKS parsing error with {len(encrypted_bytes) if 'encrypted_bytes' in locals() else 'unknown'} bytes: {error_message}")
                
                return CKKSResult(
                    success=False,
                    processing_time_ms=processing_time,
                    decrypted_value=None,
                    error_message=error_message,
                    encrypted_size_bytes=len(encrypted_bytes) if 'encrypted_bytes' in locals() else None
                )
            
            # 복호화 수행
            try:
                # 디버깅 정보 (키 통일 문제 해결용)
                logger.error(f"🔍 DEBUG: Context '{context_id}' scale: {ckks_context.global_scale}")
                logger.error(f"🔍 DEBUG: Encrypted data size: {len(encrypted_bytes)} bytes")
                logger.error(f"🔍 DEBUG: Context poly degree: {getattr(ckks_context, 'poly_modulus_degree', 'N/A')}")
                
                # 컨텍스트 상세 정보 로깅
                try:
                    ctx_info = {
                        'scale': ckks_context.global_scale,
                        'is_private': hasattr(ckks_context, '_secret_key') and ckks_context._secret_key is not None,
                        'is_public': hasattr(ckks_context, '_public_key') and ckks_context._public_key is not None
                    }
                    logger.error(f"🔍 DEBUG: Context info: {ctx_info}")
                except Exception as ctx_error:
                    logger.error(f"🔍 DEBUG: Could not get context info: {ctx_error}")
                
                decrypted_values = encrypted_vector.decrypt()
                logger.error(f"🔍 DEBUG: Raw decrypted values: {decrypted_values}")
                
                # 첫 번째 값 추출 (센서 값은 보통 단일 값)
                if isinstance(decrypted_values, list) and len(decrypted_values) > 0:
                    raw_value = decrypted_values[0]
                else:
                    raw_value = decrypted_values
                
                # === 순수 CKKS 복호화 (변조 없음) ===
                decrypted_value = float(raw_value)
                logger.error(f"🔍 DEBUG: Pure CKKS decryption result: {decrypted_value}")
                
                processing_time = (time.perf_counter() - start_time) * 1000
                
                logger.debug(f"Final result: raw={raw_value}, corrected={decrypted_value:.6f}")
                logger.debug(f"CKKS decryption successful with context '{context_id}': {decrypted_value:.6f}")
                
                return CKKSResult(
                    success=True,
                    processing_time_ms=processing_time,
                    decrypted_value=decrypted_value,
                    encrypted_size_bytes=len(encrypted_bytes)
                )
                
            except Exception as e:
                processing_time = (time.perf_counter() - start_time) * 1000
                return CKKSResult(
                    success=False,
                    processing_time_ms=processing_time,
                    decrypted_value=None,
                    error_message=f"Decryption failed: {e}",
                    encrypted_size_bytes=len(encrypted_bytes) if 'encrypted_bytes' in locals() else None
                )
                
        except Exception as e:
            processing_time = (time.perf_counter() - start_time) * 1000
            logger.error(f"CKKS decryption unexpected error: {e}")
            return CKKSResult(
                success=False,
                processing_time_ms=processing_time,
                decrypted_value=None,
                error_message=f"Unexpected error: {e}"
            )
    
    def decrypt_value(self, encrypted_data: str, context: str) -> CKKSResult:
        """
        암호화된 값 복호화
        
        Args:
            encrypted_data: CKKS 암호화된 데이터 (hex string)
            context: CKKS 컨텍스트 (hex string)
            
        Returns:
            CKKSResult: 복호화 결과
        """
        start_time = time.perf_counter()
        
        try:
            # 입력 검증
            if not encrypted_data:
                return CKKSResult(
                    success=False,
                    processing_time_ms=0.0,
                    decrypted_value=None,
                    error_message="Missing encrypted data"
                )
            
            if not context:
                return CKKSResult(
                    success=False,
                    processing_time_ms=0.0,
                    decrypted_value=None,
                    error_message="Missing context"
                )
            
            # 컨텍스트 조회 및 고정 (컨텍스트 변경 방지)
            if context in self.context_manager._contexts:
                # 지정된 컨텍스트만 사용 - 컨텍스트 변경 금지
                ckks_context = self.context_manager._contexts[context]
                
                try:
                    # 컨텍스트 상태 확인
                    context_scale = ckks_context.global_scale
                    logger.debug(f"Using FIXED context '{context}' - Scale: {context_scale}")
                    
                except Exception as ctx_error:
                    logger.error(f"Context '{context}' state error: {ctx_error}")
                    processing_time = (time.perf_counter() - start_time) * 1000
                    return CKKSResult(
                        success=False,
                        processing_time_ms=processing_time,
                        decrypted_value=None,
                        error_message=f"Context '{context}' state error: {ctx_error}"
                    )
            else:
                processing_time = (time.perf_counter() - start_time) * 1000
                available_contexts = list(self.context_manager._contexts.keys())
                return CKKSResult(
                    success=False,
                    processing_time_ms=processing_time,
                    decrypted_value=None,
                    error_message=f"Context '{context}' not found. Available: {available_contexts}"
                )
            
            # 암호화된 데이터 파싱 - 단순화 및 일관성 확보
            try:
                # 자동 형식 감지로 bytes 변환
                encrypted_bytes = self._decode_data(encrypted_data)
                logger.debug(f"Encrypted data size: {len(encrypted_bytes)} bytes")
                
                # 지정된 컨텍스트로만 복호화 (컨텍스트 변경 금지)
                try:
                    encrypted_vector = ts.ckks_vector_from(ckks_context, encrypted_bytes)
                    logger.debug(f"Successfully created vector with context '{context}'")
                except Exception as parse_error:
                    logger.error(f"Failed to parse with context '{context}': {parse_error}")
                    processing_time = (time.perf_counter() - start_time) * 1000
                    return CKKSResult(
                        success=False,
                        processing_time_ms=processing_time,
                        decrypted_value=None,
                        error_message=f"Failed to parse encrypted data with context '{context}': {parse_error}"
                    )
                
            except Exception as e:
                processing_time = (time.perf_counter() - start_time) * 1000
                logger.error(f"Ciphertext parsing failed - encrypted size: {len(encrypted_bytes) if 'encrypted_bytes' in locals() else 'unknown'}, error: {e}")
                return CKKSResult(
                    success=False,
                    processing_time_ms=processing_time,
                    decrypted_value=None,
                    error_message=f"Failed to parse encrypted data: {e}",
                    encrypted_size_bytes=len(encrypted_bytes) if 'encrypted_bytes' in locals() else None
                )
            
            # 복호화 수행
            try:
                # 디버깅 정보
                logger.debug(f"Context scale: {ckks_context.global_scale}")
                logger.debug(f"Encrypted data size: {len(encrypted_bytes)} bytes")
                
                # CKKS 컨텍스트 상태 정규화 (매 요청마다 클린 상태)
                original_scale = ckks_context.global_scale
                logger.debug(f"Original context scale: {original_scale}")
                
                # 복호화 시간 측정
                decryption_start = time.perf_counter()
                decrypted_values = encrypted_vector.decrypt()
                decryption_time = (time.perf_counter() - decryption_start) * 1000
                
                logger.debug(f"Raw decrypted values: {decrypted_values}")
                logger.debug(f"Decryption took: {decryption_time:.3f}ms")
                
                # 첫 번째 값 추출 (센서 값은 보통 단일 값)
                if isinstance(decrypted_values, list) and len(decrypted_values) > 0:
                    raw_value = decrypted_values[0]
                else:
                    raw_value = decrypted_values
                
                # === 순수 CKKS 복호화 (변조 없음) ===
                decrypted_value = float(raw_value)
                logger.debug(f"Pure CKKS decryption result: {decrypted_value}")
                
            except Exception as e:
                processing_time = (time.perf_counter() - start_time) * 1000
                return CKKSResult(
                    success=False,
                    processing_time_ms=processing_time,
                    decrypted_value=None,
                    error_message=f"Decryption failed: {e}",
                    encrypted_size_bytes=len(encrypted_bytes)
                )
            
            processing_time = (time.perf_counter() - start_time) * 1000
            
            logger.debug(f"Final result: raw={raw_value}, corrected={decrypted_value:.6f}")
            logger.debug(f"Total processing: {processing_time:.3f}ms (decryption: {decryption_time:.3f}ms)")
            logger.info(f"CKKS decryption successful: {decrypted_value:.6f} (decrypt: {decryption_time:.2f}ms, total: {processing_time:.2f}ms)")
            
            return CKKSResult(
                success=True,
                processing_time_ms=processing_time,
                decrypted_value=decrypted_value,
                encrypted_size_bytes=len(encrypted_bytes)
            )
            
        except Exception as e:
            processing_time = (time.perf_counter() - start_time) * 1000
            logger.error(f"CKKS decryption unexpected error: {e}")
            return CKKSResult(
                success=False,
                processing_time_ms=processing_time,
                decrypted_value=None,
                error_message=f"Decryption error: {e}"
            )
    
    def create_test_context(self) -> str:
        """테스트용 컨텍스트 생성 (hex string 반환)"""
        try:
            context = ts.context(
                ts.SCHEME_TYPE.CKKS,
                poly_modulus_degree=self.poly_modulus_degree,
                coeff_mod_bit_sizes=self.coeff_mod_bit_sizes
            )
            context.global_scale = self.scale
            context.generate_galois_keys()
            
            # 컨텍스트를 hex string으로 직렬화
            context_bytes = context.serialize()
            return context_bytes.hex()
            
        except Exception as e:
            logger.error(f"Failed to create test context: {e}")
            raise RuntimeError(f"Test context creation failed: {e}")
    
    def encrypt_test_value(self, value: float, context_hex: str) -> str:
        """테스트용 값 암호화 (hex string 반환)"""
        try:
            context = self._create_context_from_data(context_hex)
            
            # 값을 암호화
            encrypted_vector = ts.ckks_vector(context, [value])
            
            # 암호문을 hex string으로 직렬화
            encrypted_bytes = encrypted_vector.serialize()
            return encrypted_bytes.hex()
            
        except Exception as e:
            logger.error(f"Failed to encrypt test value: {e}")
            raise RuntimeError(f"Test encryption failed: {e}")
    
    def benchmark_performance(self, iterations: int = 100) -> Dict[str, Any]:
        """성능 벤치마크"""
        try:
            # 테스트 컨텍스트 생성
            context_hex = self.create_test_context()
            
            # 테스트 데이터 생성
            test_values = [25.5, 42.3, 100.7, -10.2, 0.0]
            encrypted_data = []
            
            # 암호화
            for value in test_values:
                encrypted_hex = self.encrypt_test_value(value, context_hex)
                encrypted_data.append((encrypted_hex, value))
            
            # 복호화 벤치마크
            start_time = time.perf_counter()
            success_count = 0
            
            for _ in range(iterations):
                for encrypted_hex, original_value in encrypted_data:
                    result = self.decrypt_value(encrypted_hex, context_hex)
                    if result.success and abs(result.decrypted_value - original_value) < 1e-3:
                        success_count += 1
            
            total_time = (time.perf_counter() - start_time) * 1000
            total_operations = iterations * len(test_values)
            
            results = {
                "iterations": iterations,
                "test_values_count": len(test_values),
                "total_operations": total_operations,
                "success_count": success_count,
                "success_rate": success_count / total_operations,
                "total_time_ms": total_time,
                "avg_time_ms": total_time / total_operations,
                "throughput_ops_per_sec": total_operations * 1000 / total_time,
                "poly_modulus_degree": self.poly_modulus_degree,
                "scale": self.scale
            }
            
            logger.info(f"CKKS benchmark results: {results}")
            return results
            
        except Exception as e:
            logger.error(f"CKKS benchmark failed: {e}")
            return {"error": str(e)}
    
    def get_algorithm_info(self) -> Dict[str, Any]:
        """알고리즘 정보 반환"""
        return {
            "algorithm": "CKKS",
            "scheme": "Homomorphic Encryption",
            "type": "Approximate",
            "poly_modulus_degree": self.poly_modulus_degree,
            "coeff_mod_bit_sizes": self.coeff_mod_bit_sizes,
            "scale": self.scale,
            "security_level_bits": 128 if self.poly_modulus_degree >= 8192 else 80,
            "supports_addition": True,
            "supports_multiplication": True,
            "supports_scalar_multiplication": True,
            "supports_rotation": True,
            "approximate_arithmetic": True,
            "quantum_resistant": True,
            "description": "CKKS homomorphic encryption for approximate arithmetic on encrypted real numbers"
        }
    
    def __str__(self) -> str:
        return f"CKKSVerifier(poly_degree={self.poly_modulus_degree}, scale=2^{int(np.log2(self.scale))})"


# ============================================================================
# 모듈 레벨 전역 인스턴스 생성 (import 시점에 바로 초기화)
# ============================================================================
logger.info("Initializing global CKKSContextManager...")
GLOBAL_CONTEXT_MANAGER = CKKSContextManager()
logger.success(f"Global CKKS context manager ready with {len(GLOBAL_CONTEXT_MANAGER.list_contexts())} contexts")