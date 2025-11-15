"""
Elliptic Curve Group 초기화 모듈
클라이언트와 동일한 방식으로 secp256k1 곡선과 기저점(G, H)를 초기화
"""
from petlib.ec import EcGroup, EcPt
from petlib.bn import Bn
from hashlib import sha256
from loguru import logger

# Singleton 인스턴스
_GROUP = None
_G = None
_H = None
_ORDER = None


def initialize_curve():
    """곡선 및 기저점 초기화 (클라이언트와 동일 방식)"""
    global _GROUP, _G, _H, _ORDER

    if _GROUP is not None:
        return  # Already initialized

    # secp256k1 곡선 (EcGroup 714)
    _GROUP = EcGroup(714)
    _G = _GROUP.generator()
    _ORDER = _GROUP.order()

    # H 생성 (클라이언트와 동일한 방식)
    # H = hash(G || "bulletproof_h") * G
    g_bytes = _G.export()
    h_hash = sha256(g_bytes + b"bulletproof_h").digest()
    h_scalar = Bn.from_binary(h_hash) % _ORDER
    _H = h_scalar * _G

    logger.info(f"✓ Curve initialized: secp256k1 (group 714)")
    logger.info(f"✓ Generator G: {_G.export().hex()[:32]}...")
    logger.info(f"✓ Generator H: {_H.export().hex()[:32]}...")
    logger.info(f"✓ Group order: {_ORDER.hex()[:32]}...")


def get_group() -> EcGroup:
    """Get initialized elliptic curve group"""
    if _GROUP is None:
        initialize_curve()
    return _GROUP


def get_generator_g() -> EcPt:
    """Get generator G"""
    if _G is None:
        initialize_curve()
    return _G


def get_generator_h() -> EcPt:
    """Get generator H"""
    if _H is None:
        initialize_curve()
    return _H


def get_order() -> Bn:
    """Get group order"""
    if _ORDER is None:
        initialize_curve()
    return _ORDER


def verify_pedersen_opening(commitment_hex: str, x: int, r: int) -> bool:
    """
    Pedersen Commitment Opening 검증

    V = x·G + r·H 가 commitment와 일치하는지 확인

    Args:
        commitment_hex: 커밋먼트 V (hex string)
        x: 센서 값 (이미 ×1000 스케일 적용됨)
        r: 블라인딩 팩터

    Returns:
        True if valid opening, False otherwise
    """
    try:
        if _G is None or _H is None:
            initialize_curve()

        # 커밋먼트 파싱
        commitment_bytes = bytes.fromhex(commitment_hex)
        V = EcPt.from_binary(commitment_bytes, _GROUP)

        # V' = x·G + r·H 계산
        x_bn = Bn(x)
        r_bn = Bn(r)
        V_prime = x_bn * _G + r_bn * _H

        # 비교
        is_valid = (V == V_prime)

        if not is_valid:
            logger.warning(f"Pedersen opening verification failed:")
            logger.warning(f"  Expected V : {V.export().hex()[:60]}...")
            logger.warning(f"  Computed V': {V_prime.export().hex()[:60]}...")

        return is_valid

    except Exception as e:
        logger.error(f"Error in Pedersen opening verification: {e}")
        return False


# 모듈 로드 시 초기화
initialize_curve()
