"""
Bulletproof 서버 지문(Fingerprint) 및 디버그 모듈

목적:
1. 정상 세션의 지문을 저장/조회
2. 중간값 에코 디버그 제공
3. 자동 대조 및 원인 판정
"""
import os
import json
import time
from typing import Dict, Any, Optional, Tuple
from dataclasses import dataclass, asdict
from hashlib import sha256
from loguru import logger
from pathlib import Path


@dataclass
class ServerFingerprint:
    """서버 암호화 설정 지문"""
    server_mode: str  # PRODUCTION / DEVELOPMENT
    domain_tag: str  # BP_DOMAIN
    generator_scheme: str  # deterministic_hash_based
    hash_to_point: str  # SHA256-based
    bit_length: int  # 32
    fs_transcript_order: str  # V || A || S || T1 || T2
    Gi_set_digest: str  # SHA256 of G_vec concatenated
    Hi_set_digest: str  # SHA256 of H_vec concatenated
    G_compressed: str  # Generator G compressed hex
    H_compressed: str  # Generator H compressed hex
    curve: str  # secp256k1
    curve_id: int  # 714
    timestamp: int  # Unix timestamp


@dataclass
class DebugIntermediateValues:
    """검증 중간값 (debug=true 시 반환)"""
    # Commitment points (compressed hex)
    V: str
    A: str
    S: str
    T1: str
    T2: str

    # Challenges (hex scalars)
    y: str
    z: str
    x: str

    # Scalars (hex)
    tau_x: str
    mu: str
    t_hat: str

    # Equation components (compressed hex)
    Left: str
    Right: str
    left_equals_right: bool

    # Additional computation values
    sum_y_powers: str  # Σy^i
    sum_2_powers: str  # Σ2^i
    i_range: str  # "0..31"
    encoding: str  # "big-endian, compressed SEC1"

    # Delta computation
    delta_y_z: str


@dataclass
class RootCauseAnalysis:
    """불일치 원인 분석 결과"""
    root_cause: str  # generator_mismatch | domain_tag_mismatch | transcript_order | quantization | scalar_encoding
    evidence: str  # "항목=…, 센서(과거)=…, 서버(현재)=…"
    fix_instruction: str  # 한 줄 수정 안내
    priority: int  # 우선순위 (1이 가장 높음)


class BulletproofFingerprintManager:
    """Bulletproof 지문 관리자"""

    FINGERPRINT_FILE = Path(__file__).parent.parent / "data" / "last_success_fingerprint.json"

    def __init__(self):
        self.data_dir = Path(__file__).parent.parent / "data"
        self.data_dir.mkdir(exist_ok=True)

    def generate_server_fingerprint(self, verifier) -> ServerFingerprint:
        """현재 서버 설정으로 지문 생성

        Args:
            verifier: BulletproofVerifier 인스턴스
        """
        # Gi/Hi digest 계산 (압축점 결합 후 SHA-256)
        gi_concat = b""
        hi_concat = b""
        for i in range(verifier.bit_length):
            gi_concat += verifier.g_vec[i].export()
            hi_concat += verifier.h_vec[i].export()

        gi_digest = sha256(gi_concat).hexdigest()
        hi_digest = sha256(hi_concat).hexdigest()

        return ServerFingerprint(
            server_mode="PRODUCTION" if not verifier.development_mode else "DEVELOPMENT",
            domain_tag=os.getenv('BP_DOMAIN', 'ICS_BULLETPROOF_VERIFIER_v1'),
            generator_scheme="deterministic_hash_based",
            hash_to_point="SHA256-based",
            bit_length=verifier.bit_length,
            fs_transcript_order="V || A || S || T1 || T2",
            Gi_set_digest=gi_digest,
            Hi_set_digest=hi_digest,
            G_compressed=verifier.g.export().hex(),
            H_compressed=verifier.h.export().hex(),
            curve="secp256k1",
            curve_id=714,
            timestamp=int(time.time())
        )

    def save_success_fingerprint(self, fingerprint: ServerFingerprint):
        """성공한 세션의 지문 저장"""
        try:
            with open(self.FINGERPRINT_FILE, 'w') as f:
                json.dump(asdict(fingerprint), f, indent=2)
            logger.info(f"✅ Success fingerprint saved: {self.FINGERPRINT_FILE}")
        except Exception as e:
            logger.error(f"Failed to save fingerprint: {e}")

    def load_last_success_fingerprint(self) -> Optional[ServerFingerprint]:
        """마지막 성공 지문 로드"""
        try:
            if not self.FINGERPRINT_FILE.exists():
                return None
            with open(self.FINGERPRINT_FILE, 'r') as f:
                data = json.load(f)
            return ServerFingerprint(**data)
        except Exception as e:
            logger.error(f"Failed to load fingerprint: {e}")
            return None

    def compare_fingerprints(
        self,
        sensor_profile: Dict[str, Any],
        server_fingerprint: ServerFingerprint
    ) -> Optional[RootCauseAnalysis]:
        """센서 프로파일과 서버 지문 비교하여 첫 불일치 지점 반환

        우선순위 순서:
        1. generator_mismatch (G, H, Gi_set_digest, Hi_set_digest)
        2. domain_tag_mismatch
        3. transcript_order
        4. scalar_encoding (bit_length)
        5. quantization
        """
        checks = [
            # 1. Generator 불일치
            (
                "G_compressed",
                sensor_profile.get("G_compressed"),
                server_fingerprint.G_compressed,
                "generator_mismatch",
                1,
                "센서 G generator를 서버와 동일하게 secp256k1 표준 generator로 변경하세요"
            ),
            (
                "H_compressed",
                sensor_profile.get("H_compressed"),
                server_fingerprint.H_compressed,
                "generator_mismatch",
                1,
                "센서 H generator를 SHA256(G||'bulletproof_h')*G 방식으로 재생성하세요"
            ),
            (
                "Gi_set_digest",
                sensor_profile.get("Gi_set_digest"),
                server_fingerprint.Gi_set_digest,
                "generator_mismatch",
                1,
                "센서 G_vec를 SHA256('bulletproof_g_{i}')*G 방식으로 재생성하세요"
            ),
            (
                "Hi_set_digest",
                sensor_profile.get("Hi_set_digest"),
                server_fingerprint.Hi_set_digest,
                "generator_mismatch",
                1,
                "센서 H_vec를 SHA256('bulletproof_h_{i}')*G 방식으로 재생성하세요"
            ),
            # 2. Domain tag 불일치
            (
                "domain_tag",
                sensor_profile.get("domain_tag"),
                server_fingerprint.domain_tag,
                "domain_tag_mismatch",
                2,
                f"센서 domain_tag를 '{server_fingerprint.domain_tag}'로 변경하세요"
            ),
            # 3. Transcript order 불일치
            (
                "fs_transcript_order",
                sensor_profile.get("fs_transcript_order"),
                server_fingerprint.fs_transcript_order,
                "transcript_order",
                3,
                f"Fiat-Shamir 트랜스크립트 순서를 '{server_fingerprint.fs_transcript_order}'로 맞추세요"
            ),
            # 4. Bit length (scalar encoding)
            (
                "bit_length",
                sensor_profile.get("bit_length"),
                server_fingerprint.bit_length,
                "scalar_encoding",
                4,
                f"bit_length를 {server_fingerprint.bit_length}로 설정하세요"
            ),
            # 5. Hash to point 방식
            (
                "hash_to_point",
                sensor_profile.get("hash_to_point"),
                server_fingerprint.hash_to_point,
                "quantization",
                5,
                "hash_to_point 방식을 SHA256-based로 변경하세요"
            ),
        ]

        for field, sensor_val, server_val, cause, priority, fix in checks:
            if sensor_val is not None and sensor_val != server_val:
                # 값을 축약하여 표시 (64자 초과 시)
                sensor_display = str(sensor_val)[:32] + "..." if len(str(sensor_val)) > 32 else str(sensor_val)
                server_display = str(server_val)[:32] + "..." if len(str(server_val)) > 32 else str(server_val)

                return RootCauseAnalysis(
                    root_cause=cause,
                    evidence=f"{field}=불일치, 센서={sensor_display}, 서버={server_display}",
                    fix_instruction=fix,
                    priority=priority
                )

        return None  # 모든 필드 일치


class DebugValueCollector:
    """검증 중간값 수집기"""

    def __init__(self):
        self.values = {}
        self.enabled = False

    def enable(self):
        self.enabled = True
        self.values = {}

    def disable(self):
        self.enabled = False

    def collect(self, key: str, value: Any):
        if self.enabled:
            self.values[key] = value

    def get_debug_values(self) -> Optional[DebugIntermediateValues]:
        if not self.values:
            return None

        return DebugIntermediateValues(
            V=self.values.get("V", ""),
            A=self.values.get("A", ""),
            S=self.values.get("S", ""),
            T1=self.values.get("T1", ""),
            T2=self.values.get("T2", ""),
            y=self.values.get("y", ""),
            z=self.values.get("z", ""),
            x=self.values.get("x", ""),
            tau_x=self.values.get("tau_x", ""),
            mu=self.values.get("mu", ""),
            t_hat=self.values.get("t_hat", ""),
            Left=self.values.get("Left", ""),
            Right=self.values.get("Right", ""),
            left_equals_right=self.values.get("left_equals_right", False),
            sum_y_powers=self.values.get("sum_y_powers", ""),
            sum_2_powers=self.values.get("sum_2_powers", ""),
            i_range=f"0..{self.values.get('bit_length', 32) - 1}",
            encoding="big-endian, compressed SEC1",
            delta_y_z=self.values.get("delta_y_z", "")
        )


# 글로벌 인스턴스
_fingerprint_manager = None
_debug_collector = None


def get_fingerprint_manager() -> BulletproofFingerprintManager:
    global _fingerprint_manager
    if _fingerprint_manager is None:
        _fingerprint_manager = BulletproofFingerprintManager()
    return _fingerprint_manager


def get_debug_collector() -> DebugValueCollector:
    global _debug_collector
    if _debug_collector is None:
        _debug_collector = DebugValueCollector()
    return _debug_collector
