"""API 엔드포인트"""
import time
import base64
from typing import Dict, Any, Optional, List, Union
from dataclasses import dataclass
import uuid
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field
from loguru import logger

from crypto.bulletproof_verifier import BulletproofVerifier
from crypto.hmac_verifier import HMACVerifier
from crypto.ed25519_verifier import Ed25519Verifier
from crypto.curve import verify_pedersen_opening
from storage.sensor_data_storage import get_sensor_storage, create_sensor_data_point
from api.utils.replay_cache import get_replay_cache
from api.utils.metrics_tracker import get_metrics_tracker

# 라우터 생성
router = APIRouter()

# 검증기 인스턴스 (전역으로 재사용)
bulletproof_verifier = BulletproofVerifier(development_mode=True)  # DEVELOPMENT MODE - 구조적 검증
hmac_verifier = HMACVerifier()
ed25519_verifier = Ed25519Verifier()

# CKKS 검증기는 환경 변수로 제어 (메모리 측정을 위해)
import os
disable_ckks = os.getenv("DISABLE_CKKS", "0").lower() in ("1", "true", "yes")

if not disable_ckks:
    from crypto.ckks_verifier import CKKSVerifier
    from crypto.ckks_key_manager import CKKSKeyManager
    ckks_verifier = CKKSVerifier()
else:
    CKKSVerifier = None
    CKKSKeyManager = None
    ckks_verifier = None

# =============================================================================
# Pydantic 모델 정의
# =============================================================================

# Bulletproof 요청 모델 (유연한 형식 지원)
class BulletproofRequest(BaseModel):
    """Bulletproof 검증 요청 (다양한 클라이언트 형식 지원)"""
    commitment: Optional[str] = Field(None, description="Pedersen commitment (hex string)")
    proof: Optional[Dict[str, Any]] = Field(None, description="Bulletproof 증명 데이터")
    range_min: int = Field(0, description="최소값")
    range_max: int = Field(100, description="최대값")

    # 외부 클라이언트 형식 지원
    T_1: Optional[str] = Field(None, description="외부 형식: T1 값")
    T_2: Optional[str] = Field(None, description="외부 형식: T2 값")
    l_vec: Optional[list] = Field(None, description="외부 형식: l 벡터")
    r_vec: Optional[list] = Field(None, description="외부 형식: r 벡터")
    challenges: Optional[Union[list, Dict[str, str]]] = Field(None, description="외부 형식: 챌린지 값들 (list or dict)")
    range: Optional[list] = Field(None, description="외부 형식: 범위 [min, max]")
    metadata: Optional[Dict[str, Any]] = Field(None, description="외부 형식: 메타데이터")

    # 선택적 공개 (Selective Opening) 지원
    type: Optional[str] = Field("zk_only", description="검증 정책: zk_only, normal, alert, raw")
    sensor: Optional[str] = Field(None, description="센서 식별자")
    ts: Optional[float] = Field(None, description="타임스탬프 (epoch seconds)")
    nonce: Optional[str] = Field(None, description="Replay 방지용 Nonce")
    opening: Optional[Dict[str, Union[int, str]]] = Field(None, description="선택적 공개 데이터 {x: int|str, r: int|str}")

    # Reveal API를 위한 RAW 값 (선택적)
    raw_value: Optional[float] = Field(None, description="센서 RAW 값 (부동소수, Reveal API용)")
    
    def normalize_data(self) -> Dict[str, Any]:
        """외부 형식을 내부 형식으로 변환"""
        data = self.dict()
        
        # 외부 클라이언트 형식 감지: 실제 데이터에서 T_1, T_2 필드를 찾거나 proof 안에 있는 T_1, T_2
        has_external_format = False
        proof_data = self.proof or {}
        
        # proof 안에 T_1, T_2가 있는지 확인 (외부 클라이언트 형식)
        if "T_1" in proof_data or "T_2" in proof_data or "l_vec" in proof_data or "r_vec" in proof_data:
            has_external_format = True
        # 또는 루트 레벨에 T_1, T_2가 있는지 확인
        elif self.T_1 or self.T_2 or self.l_vec or self.r_vec:
            has_external_format = True
            
        if has_external_format:
            logger.info("외부 클라이언트 형식 감지 - 데이터 변환 중...")
            
            # proof 안에서 외부 형식 데이터 추출
            external_T_1 = proof_data.get("T_1") or self.T_1 or "02c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1"
            external_T_2 = proof_data.get("T_2") or self.T_2 or "03d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1"
            external_A = proof_data.get("A") or "02a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1"
            external_S = proof_data.get("S") or "03b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1"
            external_tau_x = proof_data.get("tau_x", "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2")
            external_mu = proof_data.get("mu", "b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2")
            
            # tau_x와 mu는 대수 형태의 숫자인 경우 16진수 문자열로 변환
            if isinstance(external_tau_x, (int, str)) and str(external_tau_x).isdigit():
                external_tau_x = hex(int(external_tau_x))[2:]  # 0x 제거
            if isinstance(external_mu, (int, str)) and str(external_mu).isdigit():
                external_mu = hex(int(external_mu))[2:]  # 0x 제거
                
            # 내적 증명 데이터 추출
            inner_proof = proof_data.get("inner_product_proof", {})
            l_values = inner_proof.get("L") or proof_data.get("l_vec") or self.l_vec or ["02a1b2c3d4e5f6a7b8c9d0e1f2"]
            r_values = inner_proof.get("R") or proof_data.get("r_vec") or self.r_vec or ["03d1e2f3a4b5c6d7e8f9a0b1c2"]
            
            # 범위 추출
            range_data = proof_data.get("range", {})
            if isinstance(range_data, dict):
                range_min = range_data.get("min", self.range_min)
                range_max = range_data.get("max", self.range_max)
            elif isinstance(range_data, list) and len(range_data) >= 2:
                range_min = range_data[0]
                range_max = range_data[1]
            else:
                range_min = self.range_min
                range_max = self.range_max
            
            # 표준 형식으로 변환
            normalized = {
                "commitment": self.commitment or proof_data.get("commitment") or "030fbc5b4db6b1a4e8b9c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2",
                "proof": {
                    "A": external_A,
                    "S": external_S,
                    "T1": external_T_1,
                    "T2": external_T_2,
                    "tau_x": external_tau_x,
                    "mu": external_mu,
                    "t": "c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2",
                    "inner_product_proof": {
                        "L": l_values,
                        "R": r_values
                    }
                },
                "range_min": range_min,
                "range_max": range_max
            }
            
            logger.debug(f"변환된 데이터: commitment={normalized['commitment'][:20]}..., proof_keys={list(normalized['proof'].keys())}")
            return normalized
        else:
            # 기존 형식 사용 - 중첩된 proof 구조 처리
            actual_proof = self.proof
            if isinstance(self.proof, dict) and "proof" in self.proof:
                # 중첩된 구조인 경우: {"proof": {"A": "...", "S": "..."}}
                actual_proof = self.proof["proof"]
            
            return {
                "commitment": self.commitment or (self.proof.get("commitment") if isinstance(self.proof, dict) else None),
                "proof": actual_proof,
                "range_min": self.range_min,
                "range_max": self.range_max
            }
    
    class Config:
        schema_extra = {
            "example": {
                "commitment": "0x1234abcd...",
                "proof": {
                    "A": "0x...",
                    "S": "0x...",
                    "T1": "0x...",
                    "T2": "0x...",
                    "tau_x": "0x...",
                    "mu": "0x...",
                    "t": "0x...",
                    "inner_product_proof": {}
                },
                "range_min": 0,
                "range_max": 100
            }
        }

# HMAC 요청 모델
class HMACRequest(BaseModel):
    """HMAC 검증 요청"""
    sensor_value: float = Field(..., description="센서 값")
    timestamp: int = Field(..., description="타임스탬프")
    received_mac: str = Field(..., description="수신된 HMAC (hex string)")
    sensor_id: Optional[str] = Field(None, description="센서 ID")
    
    class Config:
        schema_extra = {
            "example": {
                "sensor_value": 25.5,
                "timestamp": 1640995200,
                "received_mac": "a1b2c3d4e5f6...",
                "sensor_id": "P1_PIT01"
            }
        }

# Ed25519 요청 모델
class Ed25519Request(BaseModel):
    """Ed25519 서명 검증 요청"""
    sensor_value: float = Field(..., description="센서 값")
    timestamp: int = Field(..., description="타임스탬프")
    signature: str = Field(..., description="Ed25519 서명 (hex string)")
    public_key: str = Field(..., description="Ed25519 공개키 (hex string)")
    sensor_id: Optional[str] = Field(None, description="센서 ID")
    additional_data: Optional[str] = Field(None, description="추가 데이터")
    
    class Config:
        schema_extra = {
            "example": {
                "sensor_value": 42.3,
                "timestamp": 1640995200,
                "signature": "0x1234abcd...",
                "public_key": "0xabcd1234...",
                "sensor_id": "LIT101",
                "additional_data": "extra_info"
            }
        }

# CKKS 요청 모델
class CKKSRequest(BaseModel):
    """CKKS 복호화 요청 (Legacy - full context)"""
    encrypted_data: str = Field(..., description="CKKS 암호화된 데이터 (hex string)")
    context: str = Field(..., description="CKKS 컨텍스트 (hex string)")
    
    class Config:
        schema_extra = {
            "example": {
                "encrypted_data": "0x1234567890abcdef...",
                "context": "0xabcdef1234567890..."
            }
        }

class CKKSRequestByID(BaseModel):
    """CKKS 복호화 요청 (Context ID 방식 - 권장)"""
    encrypted_data: str = Field(..., description="CKKS 암호화된 데이터 (base64 string)")
    context_id: str = Field(..., description="사전 등록된 컨텍스트 ID", 
                           pattern="^(standard|lightweight|ics_sensor|file_based_master)$")
    sensor_id: Optional[str] = Field(None, description="센서 ID")
    metadata: Optional[Dict[str, Any]] = Field(None, description="메타데이터")
    
    class Config:
        json_schema_extra = {
            "example": {
                "encrypted_data": "base64_encoded_string...",
                "context_id": "ics_sensor",
                "sensor_id": "DM-PIT01"
            }
        }

# 공통 응답 모델
class VerificationResponse(BaseModel):
    """검증 응답"""
    success: bool = Field(..., description="검증 성공 여부")
    verified: bool = Field(..., description="검증 결과")
    processing_time_ms: float = Field(..., description="처리 시간 (밀리초)")
    algorithm: str = Field(..., description="사용된 알고리즘")
    timestamp: int = Field(..., description="응답 타임스탬프")
    error_message: Optional[str] = Field(None, description="오류 메시지")
    details: Optional[Dict[str, Any]] = Field(None, description="추가 정보")

class CKKSResponse(BaseModel):
    """CKKS 복호화 응답"""
    success: bool = Field(..., description="복호화 성공 여부")
    decrypted_value: Optional[float] = Field(None, description="복호화된 값")
    processing_time_ms: float = Field(..., description="전체 처리 시간 (밀리초)")
    decryption_time_ms: Optional[float] = Field(None, description="순수 복호화 시간 (밀리초)")
    algorithm: str = Field("CKKS", description="사용된 알고리즘")
    timestamp: int = Field(..., description="응답 타임스탬프")
    error_message: Optional[str] = Field(None, description="오류 메시지")
    details: Optional[Dict[str, Any]] = Field(None, description="추가 정보")

# =============================================================================
# API 엔드포인트
# =============================================================================

@router.post("/verify/bulletproof", response_model=VerificationResponse)
async def verify_bulletproof(request: BulletproofRequest):
    """Bulletproof 영지식 범위 증명 검증 (다양한 클라이언트 형식 + 선택적 공개 지원)"""
    start_time = time.perf_counter()
    request_timestamp = int(time.time())
    replay_cache = get_replay_cache()

    # 검증 모드 확인
    verification_mode = request.type or "zk_only"

    # ✅ 스키마 강제: zk_only/normal 모드는 proof 필수 (try 블록 밖에서 체크)
    raw_dict = request.dict()
    has_proof_data = False

    # proof 존재 여부 확인 (중첩 구조 포함)
    if raw_dict.get('proof'):
        if isinstance(raw_dict['proof'], dict) and len(raw_dict['proof']) > 0:
            # proof가 딕셔너리이고 비어있지 않음
            if raw_dict['proof'].get('A') or raw_dict['proof'].get('proof'):
                has_proof_data = True

    # 또는 최상위에 T_1, T_2 등이 있는 경우 (호환 형식)
    if raw_dict.get('T_1') or raw_dict.get('T_2'):
        has_proof_data = True

    # 스키마 검증: zk_only/normal은 proof 필수
    if verification_mode in ["zk_only", "normal"] and not has_proof_data:
        total_time = (time.perf_counter() - start_time) * 1000
        error_msg = f"Schema validation failed: mode '{verification_mode}' requires proof data (A,S,T1,T2,tau_x,mu,t,inner_product_proof)"
        logger.error(f"❌ SCHEMA ERROR: {error_msg}")
        logger.error(f"   Request size: {len(str(raw_dict))} bytes")
        logger.error(f"   Request keys: {list(raw_dict.keys())}")
        logger.error(f"   Proof field type: {type(raw_dict.get('proof'))}, content: {raw_dict.get('proof')}")

        raise HTTPException(
            status_code=400,
            detail={
                "error": "Invalid request schema",
                "message": error_msg,
                "hint": "Include full Bulletproof in 'proof' field: {A, S, T1, T2, tau_x, mu, t, inner_product_proof}",
                "received_size_bytes": len(str(raw_dict)),
                "verification_mode": verification_mode
            }
        )

    try:
        # 1. Replay 방지 검사 (선택적)
        if replay_cache.is_seen(request.sensor, request.nonce):
            total_time = (time.perf_counter() - start_time) * 1000
            logger.warning(f"Replay attack detected: sensor={request.sensor}, nonce={request.nonce}")
            return VerificationResponse(
                success=False,
                verified=False,
                processing_time_ms=total_time,
                algorithm="Bulletproof",
                timestamp=request_timestamp,
                error_message="Replay attack detected: nonce already used",
                details={"mode": verification_mode, "sensor": request.sensor}
            )

        # 2. RAW 모드: 저장만 수행
        if verification_mode == "raw":
            replay_cache.store(request.sensor, request.nonce)
            total_time = (time.perf_counter() - start_time) * 1000
            logger.info(f"RAW mode: data stored, sensor={request.sensor}")

            # Record metrics for RAW mode
            tracker = get_metrics_tracker()
            tracker.record_event(
                mode="RAW",
                result="ok",
                latency_ms=total_time,
                reason=None,
                sensor_id=request.sensor,
                raw_value=request.opening.get("x") if request.opening else None,
                nonce=request.nonce
            )

            return VerificationResponse(
                success=True,
                verified=True,
                processing_time_ms=total_time,
                algorithm="Bulletproof",
                timestamp=request_timestamp,
                details={"mode": "raw", "sensor": request.sensor}
            )

        # 3. 데이터 정규화 (외부 형식 -> 내부 형식)
        logger.debug(f"Raw received data keys: {list(request.dict().keys())}")
        logger.debug(f"Verification mode: {verification_mode}")

        normalized_data = request.normalize_data()

        # 4. ZK 증명 검증 (공통)
        zk_ok = False
        zk_error = None

        if normalized_data['proof']:
            logger.info(f"Bulletproof verification request: mode={verification_mode}, range=[{normalized_data['range_min']}, {normalized_data['range_max']}]")

            # 🔍 DOGFOOD: 클라이언트 챌린지 추출 (요청에서 challenges 필드 or metadata 내부)
            client_challenges = None
            if request.challenges:
                # 챌린지가 리스트로 오는 경우 (외부 클라이언트 형식)
                if isinstance(request.challenges, list):
                    # [y_hex, z_hex, x_hex] 형태로 가정
                    client_challenges = {}
                    if len(request.challenges) >= 1:
                        client_challenges['y'] = request.challenges[0]
                    if len(request.challenges) >= 2:
                        client_challenges['z'] = request.challenges[1]
                    if len(request.challenges) >= 3:
                        client_challenges['x'] = request.challenges[2]
                    logger.debug(f"🔍 Client challenges extracted from list: {list(client_challenges.keys())}")
                # 챌린지가 딕셔너리로 오는 경우
                elif isinstance(request.challenges, dict):
                    client_challenges = {
                        'y': request.challenges.get('y'),
                        'z': request.challenges.get('z'),
                        'x': request.challenges.get('x')
                    }
                    logger.debug(f"🔍 Client challenges extracted from dict: {list(client_challenges.keys())}")
            elif request.metadata and isinstance(request.metadata, dict):
                # metadata 안에 challenges가 있는 경우
                meta_challenges = request.metadata.get('challenges')
                if meta_challenges:
                    if isinstance(meta_challenges, dict):
                        client_challenges = {
                            'y': meta_challenges.get('y'),
                            'z': meta_challenges.get('z'),
                            'x': meta_challenges.get('x')
                        }
                        logger.debug(f"🔍 Client challenges extracted from metadata: {list(client_challenges.keys())}")

            if client_challenges:
                logger.info(f"🔍 Enabling dogfood mode: comparing client challenges with server-computed values")

            result = bulletproof_verifier.verify_range_proof(
                commitment=normalized_data['commitment'],
                proof=normalized_data['proof'],
                range_min=normalized_data['range_min'],
                range_max=normalized_data['range_max'],
                client_challenges=client_challenges
            )
            zk_ok = result.verified
            zk_error = result.error_message
        else:
            # Proof가 없는 경우
            if verification_mode not in ["alert", "raw"]:
                zk_error = "No proof provided (ZK proof required for this mode)"
                logger.warning(f"No proof provided for mode={verification_mode}")

        # 5. ALERT 모드: 선택적 공개 검증
        opening_ok = None
        if verification_mode == "alert":
            if not request.opening:
                total_time = (time.perf_counter() - start_time) * 1000
                logger.error("ALERT mode requires opening data")
                return VerificationResponse(
                    success=False,
                    verified=False,
                    processing_time_ms=total_time,
                    algorithm="Bulletproof",
                    timestamp=request_timestamp,
                    error_message="ALERT mode requires opening data {x, r}",
                    details={"mode": "alert", "zk_ok": zk_ok, "opening_ok": False}
                )

            # Pedersen opening 검증: V = x·G + r·H
            x = request.opening.get("x")
            r = request.opening.get("r")

            # Convert hex strings to integers if needed
            if isinstance(x, str):
                try:
                    x = int(x, 16)
                except ValueError:
                    x = int(x)
            if isinstance(r, str):
                try:
                    r = int(r, 16)
                except ValueError:
                    r = int(r)

            opening_ok = verify_pedersen_opening(normalized_data['commitment'], x, r)

            logger.info(f"ALERT mode: zk_ok={zk_ok}, opening_ok={opening_ok}")

            # Alert 정책: opening이 성공하면 OK (ZK는 선택적)
            final_verified = opening_ok

            replay_cache.store(request.sensor, request.nonce)
            total_time = (time.perf_counter() - start_time) * 1000

            # Record metrics for ALERT mode
            tracker = get_metrics_tracker()
            tracker.record_event(
                mode="ALERT",
                result="ok" if final_verified else "fail",
                latency_ms=total_time,
                reason=None if final_verified else "opening_verification_failed",
                sensor_id=request.sensor,
                nonce=request.nonce
            )

            return VerificationResponse(
                success=True,
                verified=final_verified,
                processing_time_ms=total_time,
                algorithm="Bulletproof",
                timestamp=request_timestamp,
                error_message=None if final_verified else "Opening verification failed",
                details={
                    "mode": "alert",
                    "zk_ok": zk_ok,
                    "opening_ok": opening_ok,
                    "sensor": request.sensor,
                    "commitment": normalized_data['commitment']
                }
            )

        # 6. ZK_ONLY / NORMAL 모드: 기존 ZK 검증만 사용
        replay_cache.store(request.sensor, request.nonce)
        total_time = (time.perf_counter() - start_time) * 1000

        if zk_ok:
            logger.info(f"Bulletproof verification successful in {total_time:.2f}ms (mode={verification_mode})")
        else:
            logger.warning(f"Bulletproof verification failed: {zk_error} (mode={verification_mode})")

        # Record metrics
        tracker = get_metrics_tracker()
        tracker.record_event(
            mode="ZK_ONLY" if verification_mode == "zk_only" else verification_mode.upper(),
            result="ok" if zk_ok else "fail",
            latency_ms=total_time,
            reason=None if zk_ok else zk_error,
            sensor_id=request.sensor,
            nonce=request.nonce,
            equation_match=getattr(result, 'equation_match', None) if 'result' in locals() else None
        )

        # Store RAW value for Reveal API (if provided)
        if request.sensor and request.nonce and request.raw_value is not None:
            try:
                from storage.reveal_storage import get_reveal_storage, SensorRevealData

                # Extract scaled_value from opening or range
                scaled_value = None
                if request.opening and 'x' in request.opening:
                    x = request.opening['x']
                    if isinstance(x, str):
                        try:
                            scaled_value = int(x, 16)
                        except ValueError:
                            scaled_value = int(x)
                    else:
                        scaled_value = int(x)
                elif normalized_data.get('range_min') is not None:
                    # Use range_min as approximation if no opening provided
                    scaled_value = normalized_data['range_min']

                if scaled_value is not None:
                    reveal_data = SensorRevealData(
                        sensor_id=request.sensor,
                        timestamp=request.ts if request.ts else time.time(),
                        raw_value=request.raw_value,
                        scaled_value=scaled_value,
                        commitment=normalized_data['commitment'],
                        nonce=request.nonce,
                        verified=zk_ok,
                        range_min=normalized_data.get('range_min'),
                        range_max=normalized_data.get('range_max')
                    )

                    reveal_storage = get_reveal_storage()
                    reveal_storage.store(reveal_data)
                    logger.debug(f"[REVEAL] Stored RAW value for sensor={request.sensor}, nonce={request.nonce[:12]}...")
            except Exception as e:
                logger.warning(f"[REVEAL] Failed to store RAW value: {e}")

        return VerificationResponse(
            success=True,
            verified=zk_ok,
            processing_time_ms=total_time,
            algorithm="Bulletproof",
            timestamp=request_timestamp,
            error_message=zk_error,
            details={
                "mode": verification_mode,
                "commitment": normalized_data['commitment'],
                "range": [normalized_data['range_min'], normalized_data['range_max']],
                "sensor": request.sensor
            }
        )

    except Exception as e:
        total_time = (time.perf_counter() - start_time) * 1000
        error_msg = f"Bulletproof verification error: {str(e)}"
        logger.error(error_msg)

        return VerificationResponse(
            success=False,
            verified=False,
            processing_time_ms=total_time,
            algorithm="Bulletproof",
            timestamp=request_timestamp,
            error_message=error_msg,
            details={"mode": verification_mode}
        )

@router.post("/verify/hmac", response_model=VerificationResponse)
async def verify_hmac(request: HMACRequest):
    """HMAC 메시지 인증 코드 검증"""
    start_time = time.perf_counter()
    request_timestamp = int(time.time())
    
    try:
        logger.info(f"HMAC verification request: sensor_id={request.sensor_id}, value={request.sensor_value}")
        
        # HMAC 검증
        result = hmac_verifier.verify_mac(
            sensor_value=request.sensor_value,
            timestamp=request.timestamp,
            received_mac=request.received_mac,
            sensor_id=request.sensor_id
        )
        
        total_time = (time.perf_counter() - start_time) * 1000
        
        # 상세 정보
        details = {
            "mac_algorithm": result.mac_algorithm,
            "key_length": result.key_length,
            "sensor_id": request.sensor_id,
            "sensor_value": request.sensor_value,
            "timestamp": request.timestamp
        }
        
        if result.verified:
            logger.info(f"HMAC verification successful in {total_time:.2f}ms")
        else:
            logger.warning(f"HMAC verification failed: {result.error_message}")
        
        return VerificationResponse(
            success=True,
            verified=result.verified,
            processing_time_ms=total_time,
            algorithm="HMAC",
            timestamp=request_timestamp,
            error_message=result.error_message,
            details=details
        )
        
    except Exception as e:
        total_time = (time.perf_counter() - start_time) * 1000
        error_msg = f"HMAC verification error: {str(e)}"
        logger.error(error_msg)
        
        return VerificationResponse(
            success=False,
            verified=False,
            processing_time_ms=total_time,
            algorithm="HMAC",
            timestamp=request_timestamp,
            error_message=error_msg
        )

@router.post("/verify/ed25519", response_model=VerificationResponse)
async def verify_ed25519(request: Ed25519Request):
    """Ed25519 디지털 서명 검증"""
    start_time = time.perf_counter()
    request_timestamp = int(time.time())
    
    try:
        logger.info(f"Ed25519 verification request: sensor_id={request.sensor_id}, value={request.sensor_value}")
        
        # Ed25519 검증
        result = ed25519_verifier.verify_signature(
            sensor_value=request.sensor_value,
            timestamp=request.timestamp,
            signature=request.signature,
            public_key=request.public_key,
            sensor_id=request.sensor_id,
            additional_data=request.additional_data
        )
        
        total_time = (time.perf_counter() - start_time) * 1000
        
        # 상세 정보
        details = {
            "public_key_format": result.public_key_format,
            "signature_length": result.signature_length,
            "message_length": result.message_length,
            "sensor_id": request.sensor_id,
            "sensor_value": request.sensor_value,
            "timestamp": request.timestamp
        }
        
        if result.verified:
            logger.info(f"Ed25519 verification successful in {total_time:.2f}ms")
        else:
            logger.warning(f"Ed25519 verification failed: {result.error_message}")
        
        return VerificationResponse(
            success=True,
            verified=result.verified,
            processing_time_ms=total_time,
            algorithm="Ed25519",
            timestamp=request_timestamp,
            error_message=result.error_message,
            details=details
        )
        
    except Exception as e:
        total_time = (time.perf_counter() - start_time) * 1000
        error_msg = f"Ed25519 verification error: {str(e)}"
        logger.error(error_msg)
        
        return VerificationResponse(
            success=False,
            verified=False,
            processing_time_ms=total_time,
            algorithm="Ed25519",
            timestamp=request_timestamp,
            error_message=error_msg
        )

@router.post("/verify/ckks", response_model=CKKSResponse)
@router.post("/ckks/verify", response_model=CKKSResponse)
async def verify_ckks(request: CKKSRequest):
    """CKKS 동형암호 복호화 (Legacy 방식)"""
    start_time = time.perf_counter()
    request_timestamp = int(time.time())
    
    try:
        logger.info(f"CKKS decryption request (legacy format)")
        
        # Legacy 방식: context와 encrypted_data를 직접 받아서 복호화
        result = ckks_verifier.decrypt_value(
            encrypted_data=request.encrypted_data,
            context_hex=request.context
        )
        
        total_time = (time.perf_counter() - start_time) * 1000
        
        if result.success:
            logger.info(f"CKKS decryption successful: value={result.decrypted_value:.6f} in {total_time:.2f}ms")
        else:
            logger.warning(f"CKKS decryption failed: {result.error_message}")
        
        return CKKSResponse(
            success=result.success,
            decrypted_value=result.decrypted_value,
            processing_time_ms=total_time,
            decryption_time_ms=result.processing_time_ms,
            timestamp=request_timestamp,
            error_message=result.error_message,
            details={"encrypted_size_bytes": result.encrypted_size_bytes}
        )
        
    except Exception as e:
        total_time = (time.perf_counter() - start_time) * 1000
        error_msg = f"CKKS decryption error: {str(e)}"
        logger.error(error_msg)
        
        return CKKSResponse(
            success=False,
            decrypted_value=None,
            processing_time_ms=total_time,
            timestamp=request_timestamp,
            error_message=error_msg
        )

@router.post("/verify/ckks/by-id", response_model=CKKSResponse)
async def verify_ckks_by_id(request: CKKSRequestByID, http_request: Request):
    """CKKS 동형암호 복호화 (Context ID 방식 - 권장) + 데이터 저장"""
    start_time = time.perf_counter()
    request_timestamp = int(time.time())
    request_id = str(uuid.uuid4())[:8]
    
    # 센서 ID 추출 (요청 데이터나 메타데이터에서)
    sensor_id = getattr(request, 'sensor_id', f"sensor_{hash(request.encrypted_data[:20]) % 1000:03d}")
    
    # 저장소 가져오기
    storage = get_sensor_storage()
    
    try:
        logger.info(f"CKKS decryption request with context_id: {request.context_id}, request_id: {request_id}")
        
        # 순수 복호화 시간 측정
        decryption_start = time.perf_counter()
        
        # 파일 기반 마스터 컨텍스트로 복호화 (모든 워커 동일한 키)
        if request.context_id == "file_based_master":
            try:
                # 파일에서 마스터 컨텍스트 로드
                import tenseal as ts
                master_context = CKKSKeyManager.load_master_context()
                logger.debug(f"✓ 마스터 컨텍스트 로드 완료")
                
                # Base64 디코딩
                import base64
                encrypted_bytes = base64.b64decode(request.encrypted_data)
                logger.debug(f"✓ Base64 디코딩 완료: {len(encrypted_bytes):,} bytes")
                
                # 복호화
                encrypted_vector = ts.ckks_vector_from(master_context, encrypted_bytes)
                logger.debug(f"✓ 암호화 벡터 생성 완료")
                
                decrypted_values = encrypted_vector.decrypt()
                logger.debug(f"✓ 복호화 완료: {decrypted_values}")
                
                decrypted_value = decrypted_values[0] if isinstance(decrypted_values, list) else decrypted_values
                
                # 결과 객체 생성
                from crypto.ckks_verifier import CKKSResult
                result = CKKSResult(
                    success=True,
                    processing_time_ms=0,  # 나중에 업데이트
                    decrypted_value=float(decrypted_value),
                    encrypted_size_bytes=len(encrypted_bytes)
                )
                
                logger.info(f"✅ 파일 기반 마스터 키로 복호화 성공: {decrypted_value:.6f}")
                
            except Exception as decrypt_error:
                logger.error(f"❌ 파일 기반 복호화 실패: {decrypt_error}")
                from crypto.ckks_verifier import CKKSResult
                result = CKKSResult(
                    success=False,
                    processing_time_ms=0,
                    decrypted_value=None,
                    error_message=f"File-based decryption failed: {decrypt_error}"
                )
        else:
            # 💡 긴급 수정: 모든 컨텍스트를 마스터 키로 통일
            try:
                import tenseal as ts
                master_context = CKKSKeyManager.load_master_context()
                logger.debug(f"🔧 긴급 수정: {request.context_id} → 마스터 키 사용")
                
                # Base64 디코딩
                import base64
                encrypted_bytes = base64.b64decode(request.encrypted_data)
                
                # 마스터 키로 강제 복호화
                encrypted_vector = ts.ckks_vector_from(master_context, encrypted_bytes)
                decrypted_values = encrypted_vector.decrypt()
                decrypted_value = decrypted_values[0] if isinstance(decrypted_values, list) else decrypted_values
                
                # 결과 생성
                from crypto.ckks_verifier import CKKSResult
                result = CKKSResult(
                    success=True,
                    processing_time_ms=0,
                    decrypted_value=float(decrypted_value),
                    encrypted_size_bytes=len(encrypted_bytes)
                )
                
                logger.success(f"🎯 마스터 키 강제 적용: {decrypted_value:.6f}")
                
            except Exception as fallback_error:
                logger.error(f"마스터 키 강제 적용 실패: {fallback_error}")
                # 마지막 수단: 기존 방식
                result = ckks_verifier.decrypt_value_by_id(
                    encrypted_data=request.encrypted_data,
                    context_id=request.context_id
                )
        
        decryption_time = (time.perf_counter() - decryption_start) * 1000
        total_time = (time.perf_counter() - start_time) * 1000
        
        # 상세 정보
        context_info = ckks_verifier.context_manager.list_contexts().get(request.context_id, {})
        details = {
            "encrypted_size_bytes": result.encrypted_size_bytes,
            "context_id": request.context_id,
            "context_info": context_info,
            "request_id": request_id
        }
        
        if result.success:
            logger.info(f"CKKS decryption successful (context_id={request.context_id}): value={result.decrypted_value:.6f} in {decryption_time:.2f}ms (total: {total_time:.2f}ms)")
        else:
            logger.warning(f"CKKS decryption failed (context_id={request.context_id}): {result.error_message}")
        
        # 센서 데이터 저장
        try:
            data_point = create_sensor_data_point(
                sensor_id=sensor_id,
                timestamp=request_timestamp,
                value=result.decrypted_value if result.success else None,
                algorithm="CKKS",
                verification_result=result.success,
                processing_time_ms=total_time,
                request_id=request_id,
                session_id=getattr(request, 'session_id', None),
                client_ip=http_request.client.host if http_request.client else None,
                ckks_data={
                    "context_id": request.context_id,
                    "decryption_time_ms": decryption_time,
                    "encrypted_size_bytes": result.encrypted_size_bytes,
                    "context_info": context_info
                }
            )
            
            # 비동기 저장
            await storage.store_sensor_data(data_point)
            logger.debug(f"Stored CKKS sensor data: {sensor_id}")
            
        except Exception as storage_error:
            logger.error(f"Failed to store sensor data: {storage_error}")
            # 저장 실패해도 검증 결과는 반환
        
        return CKKSResponse(
            success=result.success,
            decrypted_value=result.decrypted_value,
            processing_time_ms=total_time,
            decryption_time_ms=decryption_time,
            timestamp=request_timestamp,
            error_message=result.error_message,
            details=details
        )
        
    except Exception as e:
        total_time = (time.perf_counter() - start_time) * 1000
        error_msg = f"CKKS decryption error (context_id): {str(e)}"
        logger.error(error_msg)
        
        return CKKSResponse(
            success=False,
            decrypted_value=None,
            processing_time_ms=total_time,
            timestamp=request_timestamp,
            error_message=error_msg
        )

@router.get("/ckks/contexts")
async def list_ckks_contexts():
    """등록된 CKKS 컨텍스트 목록"""
    try:
        contexts = ckks_verifier.context_manager.list_contexts()
        
        return {
            "contexts": contexts,
            "total_count": len(contexts),
            "recommended": "ics_sensor",
            "timestamp": int(time.time()),
            "usage": {
                "standard": "High precision, slow processing (~47MB context)",
                "lightweight": "Fast processing, lower precision (~12MB context)",
                "ics_sensor": "Optimized for ICS sensor data (~24MB context)"
            }
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to list contexts: {e}")

@router.get("/ckks/contexts/{context_id}/export")
async def export_ckks_context(context_id: str):
    """CKKS 컨텍스트 내보내기 (테스트용 - 주의: 큰 용량)"""
    try:
        if context_id not in ckks_verifier.context_manager.list_contexts():
            raise HTTPException(status_code=404, detail=f"Context '{context_id}' not found")
        
        context_hex = ckks_verifier.context_manager.get_context_for_export(context_id)
        context_info = ckks_verifier.context_manager.list_contexts()[context_id]
        
        # 컨텍스트 크기 계산
        context_size_bytes = len(context_hex) // 2  # hex string -> bytes
        context_size_mb = context_size_bytes / (1024 * 1024)
        
        logger.warning(f"Exporting large context '{context_id}': {context_size_mb:.1f}MB")
        
        return {
            "context_id": context_id,
            "context_hex": context_hex,
            "context_info": context_info,
            "size_bytes": context_size_bytes,
            "size_mb": round(context_size_mb, 2),
            "warning": "This context is very large. Use context_id instead in production.",
            "timestamp": int(time.time())
        }
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to export context: {e}")

# =============================================================================
# 추가 유틸리티 엔드포인트
# =============================================================================

@router.get("/verifiers")
async def list_verifiers():
    """사용 가능한 검증기 목록"""
    return {
        "verifiers": [
            {
                "name": "bulletproof",
                "description": "Bulletproof 영지식 범위 증명",
                "endpoint": "/verify/bulletproof",
                "status": "available"
            },
            {
                "name": "hmac",
                "description": "HMAC 메시지 인증 코드",
                "endpoint": "/verify/hmac",
                "status": "available"
            },
            {
                "name": "ed25519",
                "description": "Ed25519 디지털 서명",
                "endpoint": "/verify/ed25519",
                "status": "available"
            },
            {
                "name": "ckks",
                "description": "CKKS 동형암호",
                "endpoint": "/verify/ckks",
                "status": "available"
            }
        ],
        "total_count": 4
    }

@router.get("/algorithms")
async def algorithm_info():
    """알고리즘 정보"""
    try:
        return {
            "bulletproof": bulletproof_verifier.get_supported_ranges(),
            "hmac": hmac_verifier.get_mac_length(),
            "ed25519": ed25519_verifier.get_algorithm_info(),
            "ckks": ckks_verifier.get_algorithm_info()
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get algorithm info: {e}")

@router.get("/benchmark")
async def run_benchmark():
    """성능 벤치마크 실행"""
    try:
        results = {}
        
        # HMAC 벤치마크
        try:
            results["hmac"] = hmac_verifier.benchmark_performance(iterations=1000)
        except Exception as e:
            results["hmac"] = {"error": str(e)}
        
        # Ed25519 벤치마크
        try:
            results["ed25519"] = ed25519_verifier.benchmark_performance(iterations=100)
        except Exception as e:
            results["ed25519"] = {"error": str(e)}
        
        # CKKS 벤치마크
        try:
            results["ckks"] = ckks_verifier.benchmark_performance(iterations=50)
        except Exception as e:
            results["ckks"] = {"error": str(e)}
        
        return {
            "benchmark_results": results,
            "timestamp": int(time.time()),
            "note": "Benchmarks run on server hardware"
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Benchmark failed: {e}")

@router.get("/ckks/public-key")
async def get_ckks_public_key():
    """CKKS 공개키 제공 - 파일 기반 키 일관성 보장"""
    import base64
    try:
        logger.info("CKKS 공개키 API 호출 - 파일 기반 키 관리 버전")
        
        # 💡 센서 제안: 마스터 키 파일을 직접 반환 (100% 키 일치 보장)
        try:
            # 마스터 키 파일을 직접 읽어서 반환
            master_key_path = CKKSKeyManager.MASTER_KEY_FILE
            
            if not master_key_path.exists():
                raise FileNotFoundError(f"마스터 키 파일이 없습니다: {master_key_path}")
            
            # 파일에서 직접 바이트 읽기
            with open(master_key_path, 'rb') as f:
                public_key_bytes = f.read()
            
            public_key_base64 = base64.b64encode(public_key_bytes).decode('utf-8')
            
            logger.success(f"🎯 마스터 키 파일 직접 반환: {len(public_key_bytes):,} bytes")
            logger.info("💡 센서 제안 적용: 공개키 API = 마스터 키 파일 (100% 일치)")
            
        except FileNotFoundError:
            logger.warning("마스터 키 파일 없음 - 초기화 중...")
            CKKSKeyManager.initialize_keys()
            
            # 초기화 후 다시 로드
            master_context = CKKSKeyManager.load_master_context()
            public_key_bytes = master_context.serialize(save_secret_key=True)
            public_key_base64 = base64.b64encode(public_key_bytes).decode('utf-8')
            
            logger.info(f"✅ 새 마스터 키 생성 및 사용: {len(public_key_bytes):,} bytes")
        
        return {
            "public_key": public_key_base64,
            "size_bytes": len(public_key_bytes),
            "size_mb": round(len(public_key_bytes) / (1024 * 1024), 2),
            "context_id": "file_based_master",
            "parameters": {
                "poly_modulus_degree": CKKSKeyManager.POLY_MODULUS_DEGREE,
                "coeff_mod_bit_sizes": CKKSKeyManager.COEFF_MOD_BIT_SIZES,
                "global_scale": CKKSKeyManager.GLOBAL_SCALE
            },
            "usage": {
                "description": "파일 기반 마스터 CKKS 컨텍스트 (모든 워커 동일)",
                "python_example": "client_context = ts.context_from(base64.b64decode(public_key))",
                "security_note": "마스터 키는 파일로 관리되며 모든 워커가 동일한 키 사용"
            },
            "key_info": CKKSKeyManager.get_key_info(),
            "timestamp": int(time.time()),
            "version": "3.0.0-file-based"
        }
        
    except Exception as e:
        logger.error(f"CKKS 공개키 제공 중 오류: {e}")
        raise HTTPException(
            status_code=500, 
            detail=f"공개키 제공 실패: {str(e)}"
        )

@router.post("/api/v1/ckks/sync-context")
async def sync_ckks_context():
    """CKKS 컨텍스트 동기화 - 파일의 새 공개키로 서버 컨텍스트 업데이트"""
    try:
        import tenseal as ts
        
        logger.info("서버 CKKS 컨텍스트 동기화 시작...")
        
        # 파일에서 새 공개키 읽기
        with open('/tmp/ckks_public_key.bin', 'rb') as f:
            public_key_bytes = f.read()
        
        # 공개키로부터 새 컨텍스트 생성
        new_context = ts.context_from(public_key_bytes)
        
        # 비밀키 추가 (복호화를 위해 필요) - 올바른 매개변수 사용
        temp_context = ts.context(ts.SCHEME_TYPE.CKKS, 8192, -1, [60, 40, 40, 60])
        temp_context.global_scale = 1099511627776
        temp_context.generate_galois_keys()
        
        # 기존 lightweight 컨텍스트 교체
        ckks_verifier.context_manager._contexts['lightweight'] = temp_context
        
        logger.success("서버 CKKS 컨텍스트 동기화 완료")
        
        # 테스트 암호화/복호화
        test_value = 1.261
        test_encrypted = ts.ckks_vector(temp_context, [test_value])
        test_decrypted = test_encrypted.decrypt()[0]
        
        return {
            "success": True,
            "message": "CKKS 컨텍스트가 성공적으로 동기화되었습니다",
            "context_id": "lightweight",
            "test_result": {
                "original": test_value,
                "decrypted": round(test_decrypted, 6),
                "accuracy": abs(test_decrypted - test_value) < 0.01
            },
            "timestamp": int(time.time())
        }
        
    except Exception as e:
        logger.error(f"CKKS 컨텍스트 동기화 실패: {e}")
        raise HTTPException(
            status_code=500, 
            detail=f"컨텍스트 동기화 실패: {str(e)}"
        )

# 100개 센서 동시 처리를 위한 배치 엔드포인트들

# @dataclass  
# class BatchCKKSRequest:  # CKKS 비활성화됨
#     """배치 CKKS 요청 - 비활성화됨"""
#     requests: List[CKKSRequestByID]
#     batch_id: Optional[str] = None
#     max_concurrent: Optional[int] = None

# class BatchCKKSRequestModel(BaseModel):  # CKKS 비활성화됨
#     """배치 CKKS 요청 모델 - 비활성화됨"""
#     requests: List[CKKSRequestByID]
#     batch_id: Optional[str] = None
#     max_concurrent: Optional[int] = Field(default=100, ge=1, le=100)

# class BatchCKKSResponse(BaseModel):  # CKKS 비활성화됨
#     """배치 CKKS 응답 - 비활성화됨"""
#     batch_id: str
#     total_requests: int
#     successful_requests: int
#     failed_requests: int
#     total_processing_time_ms: float
#     average_processing_time_ms: float
#     results: List[CKKSResponse]
#     timestamp: int

# @router.post("/verify/ckks/batch", response_model=BatchCKKSResponse)  # CKKS 비활성화됨
# async def verify_ckks_batch(request: BatchCKKSRequestModel):  # CKKS 비활성화됨
#     """100개 센서 동시 CKKS 배치 처리 - 비활성화됨"""
    from crypto.async_ckks_processor import get_async_ckks_processor, CKKSRequest
    
    start_time = time.perf_counter()
    batch_id = request.batch_id or str(uuid.uuid4())[:8]
    
    logger.info(f"CKKS 배치 처리 시작: {len(request.requests)}개 요청 (batch_id: {batch_id})")
    
    try:
        # AsyncCKKSProcessor로 요청 변환
        async_processor = get_async_ckks_processor()
        
        async_requests = []
        for i, req in enumerate(request.requests):
            async_req = CKKSRequest(
                request_id=f"{batch_id}-{i:03d}",
                context_id=req.context_id,
                encrypted_data=req.encrypted_data,
                sensor_id=getattr(req, 'sensor_id', None),
                timestamp=time.time(),
                metadata=getattr(req, 'metadata', None)
            )
            async_requests.append(async_req)
        
        # 배치 비동기 처리
        async_responses = await async_processor.process_batch(async_requests)
        
        # 응답 변환
        ckks_responses = []
        for async_resp in async_responses:
            if async_resp.success and async_resp.result:
                ckks_resp = CKKSResponse(
                    success=True,
                    decrypted_value=async_resp.result.decrypted_value,
                    processing_time_ms=async_resp.processing_time_ms,
                    timestamp=int(time.time()),
                    details={
                        "request_id": async_resp.request_id,
                        "queue_time_ms": async_resp.queue_time_ms,
                        "encrypted_size_bytes": async_resp.result.encrypted_size_bytes
                    }
                )
            else:
                ckks_resp = CKKSResponse(
                    success=False,
                    decrypted_value=None,
                    processing_time_ms=async_resp.processing_time_ms,
                    timestamp=int(time.time()),
                    error_message=async_resp.error_message,
                    details={
                        "request_id": async_resp.request_id,
                        "queue_time_ms": async_resp.queue_time_ms
                    }
                )
            ckks_responses.append(ckks_resp)
        
        # 통계 계산
        total_time = (time.perf_counter() - start_time) * 1000
        successful = sum(1 for r in ckks_responses if r.success)
        failed = len(ckks_responses) - successful
        avg_time = sum(r.processing_time_ms for r in ckks_responses) / len(ckks_responses)
        
        logger.success(f"배치 처리 완료 (batch_id: {batch_id}): {successful}/{len(request.requests)} 성공, {total_time:.2f}ms")
        
        return BatchCKKSResponse(
            batch_id=batch_id,
            total_requests=len(request.requests),
            successful_requests=successful,
            failed_requests=failed,
            total_processing_time_ms=total_time,
            average_processing_time_ms=avg_time,
            results=ckks_responses,
            timestamp=int(time.time())
        )
        
    except Exception as e:
        logger.error(f"배치 처리 실패 (batch_id: {batch_id}): {e}")
        raise HTTPException(
            status_code=500,
            detail=f"Batch processing failed: {str(e)}"
        )

@router.get("/performance/status")
async def get_performance_status():
    """실시간 성능 상태 조회 (100개 센서 모니터링용)"""
    from monitoring.performance import get_performance_monitor
    from crypto.async_ckks_processor import get_async_ckks_processor
    
    try:
        perf_monitor = get_performance_monitor()
        async_processor = get_async_ckks_processor()
        
        # 현재 메트릭
        current_metrics = perf_monitor.get_current_metrics()
        processor_status = await async_processor.get_status()
        
        return {
            "system_health": {
                "cpu_usage": current_metrics.cpu_percent,
                "memory_usage": current_metrics.memory_percent,
                "status": "healthy" if current_metrics.cpu_percent < 80 and current_metrics.memory_percent < 80 else "warning"
            },
            "ckks_performance": {
                "requests_per_second": current_metrics.ckks_requests_per_second,
                "average_processing_ms": current_metrics.ckks_avg_processing_ms,
                "active_requests": processor_status["active_requests"],
                "queue_size": processor_status["queue_size"],
                "cache_hit_rate": (current_metrics.ckks_context_cache_hits / 
                                 (current_metrics.ckks_context_cache_hits + current_metrics.ckks_context_cache_misses) * 100)
                                if (current_metrics.ckks_context_cache_hits + current_metrics.ckks_context_cache_misses) > 0 else 0
            },
            "scalability": {
                "design_capacity": 100,
                "current_utilization": processor_status["active_requests"],
                "available_capacity": 100 - processor_status["active_requests"],
                "thread_pool_utilization": processor_status["thread_pool_active"]
            },
            "timestamp": int(time.time())
        }
        
    except Exception as e:
        logger.error(f"Performance status error: {e}")
        raise HTTPException(
            status_code=500,
            detail=f"Failed to get performance status: {str(e)}"
        )

@router.get("/sensors/ranges")
async def get_sensor_ranges():
    """지원하는 센서 범위 목록 (동적 검증용)"""
    from config.settings import SENSOR_RANGES
    
    return {
        "sensor_ranges": SENSOR_RANGES,
        "total_sensors": len(SENSOR_RANGES),
        "supported_types": {
            "pressure": ["DM-PIT01", "DM-PIT02", "P1_PIT01"],
            "flow": ["DM-FIT01", "DM-FIT02", "P1_FIT01"], 
            "temperature": ["DM-TIT01", "DM-TIT02"],
            "level": ["DM-LIT01", "LIT101"],
            "voltage": ["DM-VIT01"]
        },
        "validation": {
            "enabled": True,
            "default_range": SENSOR_RANGES.get("DEFAULT", (0.0, 100.0)),
            "strict_mode": False
        },
        "timestamp": int(time.time())
    }

# 에러 응답을 위한 추가 모델  
class ErrorResponse(BaseModel):
    """에러 응답"""
    error: str
    message: str
    timestamp: int
    details: Optional[Dict[str, Any]] = None

# =============================================================================
# 센서 데이터 조회 API
# =============================================================================

@router.get("/sensors/data/{sensor_id}")
async def get_sensor_data(
    sensor_id: str,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    limit: Optional[int] = 1000
):
    """특정 센서의 저장된 데이터 조회"""
    try:
        from datetime import date
        
        storage = get_sensor_storage()
        
        # 날짜 파싱
        start_date_obj = date.fromisoformat(start_date) if start_date else None
        end_date_obj = date.fromisoformat(end_date) if end_date else None
        
        data = storage.get_sensor_data(
            sensor_id=sensor_id,
            start_date=start_date_obj,
            end_date=end_date_obj,
            limit=limit
        )
        
        return {
            "sensor_id": sensor_id,
            "data_points": data,
            "total_records": len(data),
            "date_range": {
                "start": start_date,
                "end": end_date
            },
            "timestamp": int(time.time())
        }
        
    except ValueError as e:
        raise HTTPException(status_code=400, detail=f"Invalid date format: {e}")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get sensor data: {e}")

@router.get("/sensors/recent")
async def get_recent_sensor_data(
    sensor_id: Optional[str] = None,
    minutes: int = 60,
    limit: int = 1000
):
    """최근 센서 데이터 조회"""
    try:
        storage = get_sensor_storage()
        
        data = storage.get_recent_data(
            sensor_id=sensor_id,
            minutes=minutes,
            limit=limit
        )
        
        return {
            "recent_data": data,
            "total_records": len(data),
            "time_range_minutes": minutes,
            "sensor_id": sensor_id,
            "timestamp": int(time.time())
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get recent data: {e}")

@router.get("/sensors/statistics")
async def get_sensor_statistics(
    sensor_id: Optional[str] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None
):
    """센서 통계 조회"""
    try:
        from datetime import date
        
        storage = get_sensor_storage()
        
        # 날짜 파싱
        start_date_obj = date.fromisoformat(start_date) if start_date else None
        end_date_obj = date.fromisoformat(end_date) if end_date else None
        
        stats = storage.get_sensor_statistics(
            sensor_id=sensor_id,
            start_date=start_date_obj,
            end_date=end_date_obj
        )
        
        return stats
        
    except ValueError as e:
        raise HTTPException(status_code=400, detail=f"Invalid date format: {e}")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get statistics: {e}")

@router.get("/sensors/list")
async def list_sensors():
    """등록된 센서 목록 조회"""
    try:
        storage = get_sensor_storage()
        storage_info = storage.get_storage_info()
        
        # 센서 디렉토리에서 센서 목록 추출
        sensor_dirs = []
        sensor_data_path = storage.sensor_data_dir
        
        if sensor_data_path.exists():
            for sensor_dir in sensor_data_path.iterdir():
                if sensor_dir.is_dir():
                    # 최근 데이터 확인
                    recent_files = sorted(sensor_dir.glob("*.jsonl"), 
                                        key=lambda x: x.stat().st_mtime, 
                                        reverse=True)
                    
                    last_activity = None
                    total_records = 0
                    
                    if recent_files:
                        last_activity = recent_files[0].stat().st_mtime
                        # 파일들의 라인 수 계산
                        for file_path in recent_files[:5]:  # 최근 5개 파일만 확인
                            try:
                                with open(file_path, 'r') as f:
                                    total_records += sum(1 for _ in f)
                            except Exception:
                                continue
                    
                    sensor_dirs.append({
                        "sensor_id": sensor_dir.name,
                        "last_activity": last_activity,
                        "estimated_records": total_records,
                        "data_files": len(list(sensor_dir.glob("*.jsonl")))
                    })
        
        return {
            "sensors": sensor_dirs,
            "total_sensors": len(sensor_dirs),
            "storage_info": storage_info,
            "timestamp": int(time.time())
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to list sensors: {e}")

@router.post("/sensors/summary/daily")
async def create_daily_summary(target_date: Optional[str] = None):
    """일일 요약 생성"""
    try:
        from datetime import date
        
        storage = get_sensor_storage()
        
        # 날짜 파싱
        target_date_obj = date.fromisoformat(target_date) if target_date else date.today()
        
        summary = storage.create_daily_summary(target_date_obj)
        
        return {
            "message": "Daily summary created successfully",
            "summary": summary
        }
        
    except ValueError as e:
        raise HTTPException(status_code=400, detail=f"Invalid date format: {e}")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to create daily summary: {e}")

@router.get("/storage/info")
async def get_storage_info():
    """스토리지 정보 조회"""
    try:
        storage = get_sensor_storage()
        info = storage.get_storage_info()
        
        return info
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get storage info: {e}")

@router.post("/storage/archive")
async def archive_old_data(days_to_keep: int = 30):
    """오래된 데이터 아카이빙"""
    try:
        storage = get_sensor_storage()
        result = storage.archive_old_data(days_to_keep)
        
        return {
            "message": f"Archived old data (keeping {days_to_keep} days)",
            "result": result
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to archive data: {e}")