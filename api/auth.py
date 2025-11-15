"""
API 인증 및 인가 모듈
===================

Reveal API를 위한 관리자 인증 시스템
- API Key 기반 인증
- 환경 변수로 관리자 키 관리
"""

import os
from typing import Optional
from fastapi import Header, HTTPException, status
from loguru import logger

# 환경 변수에서 관리자 API 키 로드
# 기본값은 개발용, Production 환경에서는 반드시 환경 변수로 설정 필요
ADMIN_API_KEYS = os.getenv("ADMIN_API_KEYS", "dev_admin_key_12345").split(",")

class AuthenticationError(Exception):
    """인증 오류"""
    pass

def verify_admin_api_key(
    x_api_key: Optional[str] = Header(None, description="Admin API Key"),
    authorization: Optional[str] = Header(None, description="Bearer token")
) -> str:
    """
    관리자 API 키 검증

    두 가지 인증 방식 지원:
    1. X-API-Key 헤더
    2. Authorization: Bearer <key> 헤더

    Args:
        x_api_key: X-API-Key 헤더 값
        authorization: Authorization 헤더 값

    Returns:
        인증된 API 키

    Raises:
        HTTPException: 인증 실패 시
    """
    api_key = None

    # X-API-Key 헤더 확인
    if x_api_key:
        api_key = x_api_key
        logger.debug(f"[AUTH] API Key provided via X-API-Key header")

    # Authorization Bearer 헤더 확인
    elif authorization:
        if authorization.startswith("Bearer "):
            api_key = authorization[7:]  # "Bearer " 제거
            logger.debug(f"[AUTH] API Key provided via Authorization Bearer header")
        else:
            logger.warning(f"[AUTH] Invalid Authorization header format")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid Authorization header format. Use 'Bearer <key>'",
                headers={"WWW-Authenticate": "Bearer"}
            )

    # 인증 정보가 없는 경우
    if not api_key:
        logger.warning(f"[AUTH] No authentication credentials provided")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Provide X-API-Key or Authorization header",
            headers={"WWW-Authenticate": "Bearer"}
        )

    # API 키 검증
    if api_key not in ADMIN_API_KEYS:
        logger.warning(f"[AUTH] Invalid API key provided: {api_key[:10]}...")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid API key. Access denied"
        )

    logger.info(f"[AUTH] Admin authentication successful")
    return api_key


def get_api_key_for_testing() -> str:
    """테스트용 API 키 반환"""
    return ADMIN_API_KEYS[0]
