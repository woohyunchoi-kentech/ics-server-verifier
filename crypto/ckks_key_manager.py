"""CKKS 키 관리자 - 파일 기반 키 페어 일관성 보장"""
import os
import time
import tenseal as ts
from pathlib import Path
from typing import Optional, Tuple
from loguru import logger
import filelock


class CKKSKeyManager:
    """파일 기반 CKKS 키 관리자 - 멀티워커 환경 지원"""
    
    KEY_DIR = Path("keys")
    MASTER_KEY_FILE = KEY_DIR / "ckks_master_context.bin"
    PUBLIC_KEY_FILE = KEY_DIR / "ckks_public_context.bin"
    LOCK_FILE = KEY_DIR / ".ckks_lock"
    
    # CKKS 파라미터 (모든 워커 동일)
    POLY_MODULUS_DEGREE = 8192
    COEFF_MOD_BIT_SIZES = [60, 40, 40, 60]
    GLOBAL_SCALE = 2**40
    
    @classmethod
    def initialize_keys(cls, force_regenerate: bool = False) -> None:
        """마스터 키 페어 초기화 (서버 시작 시 1회만)"""
        
        # 키 디렉토리 생성
        cls.KEY_DIR.mkdir(exist_ok=True)
        
        # 파일 락으로 동시 접근 방지
        lock = filelock.FileLock(str(cls.LOCK_FILE), timeout=10)
        
        try:
            with lock:
                # 키가 이미 존재하고 재생성 안 하는 경우
                if cls.MASTER_KEY_FILE.exists() and not force_regenerate:
                    logger.info(f"✅ 기존 마스터 키 사용: {cls.MASTER_KEY_FILE}")
                    return
                
                logger.warning("🔑 새로운 CKKS 마스터 키 페어 생성 중...")
                
                # 새 컨텍스트 생성
                context = ts.context(
                    ts.SCHEME_TYPE.CKKS,
                    poly_modulus_degree=cls.POLY_MODULUS_DEGREE,
                    coeff_mod_bit_sizes=cls.COEFF_MOD_BIT_SIZES
                )
                context.global_scale = cls.GLOBAL_SCALE
                context.generate_galois_keys()
                
                # 전체 컨텍스트 저장 (비밀키 포함 - 복호화용)
                master_bytes = context.serialize(save_secret_key=True)
                with open(cls.MASTER_KEY_FILE, "wb") as f:
                    f.write(master_bytes)
                
                # 공개키만 저장 (암호화용)
                public_bytes = context.serialize(save_secret_key=False)
                with open(cls.PUBLIC_KEY_FILE, "wb") as f:
                    f.write(public_bytes)
                
                # 파일 권한 설정 (보안)
                os.chmod(cls.MASTER_KEY_FILE, 0o600)  # 소유자만 읽기/쓰기
                os.chmod(cls.PUBLIC_KEY_FILE, 0o644)  # 모두 읽기 가능
                
                logger.success(f"✅ 새 마스터 키 생성 완료:")
                logger.info(f"  - 마스터 키: {cls.MASTER_KEY_FILE} ({len(master_bytes):,} bytes)")
                logger.info(f"  - 공개 키: {cls.PUBLIC_KEY_FILE} ({len(public_bytes):,} bytes)")
                
        except filelock.Timeout:
            logger.error("키 초기화 중 락 획득 실패 - 다른 프로세스가 사용 중")
            raise RuntimeError("Failed to acquire lock for key initialization")
    
    @classmethod
    def load_master_context(cls) -> ts.Context:
        """마스터 컨텍스트 로드 (모든 워커 동일)"""
        
        if not cls.MASTER_KEY_FILE.exists():
            raise FileNotFoundError(
                f"마스터 키 파일이 없습니다: {cls.MASTER_KEY_FILE}\n"
                "서버 시작 전 CKKSKeyManager.initialize_keys() 실행 필요"
            )
        
        try:
            with open(cls.MASTER_KEY_FILE, "rb") as f:
                context_bytes = f.read()
            
            context = ts.context_from(context_bytes)
            logger.debug(f"마스터 컨텍스트 로드 완료 ({len(context_bytes):,} bytes)")
            return context
            
        except Exception as e:
            logger.error(f"마스터 컨텍스트 로드 실패: {e}")
            raise RuntimeError(f"Failed to load master context: {e}")
    
    @classmethod
    def load_public_context(cls) -> ts.Context:
        """공개키 컨텍스트 로드 (암호화 전용)"""
        
        if not cls.PUBLIC_KEY_FILE.exists():
            raise FileNotFoundError(
                f"공개키 파일이 없습니다: {cls.PUBLIC_KEY_FILE}\n"
                "서버 시작 전 CKKSKeyManager.initialize_keys() 실행 필요"
            )
        
        try:
            with open(cls.PUBLIC_KEY_FILE, "rb") as f:
                context_bytes = f.read()
            
            context = ts.context_from(context_bytes)
            logger.debug(f"공개키 컨텍스트 로드 완료 ({len(context_bytes):,} bytes)")
            return context
            
        except Exception as e:
            logger.error(f"공개키 컨텍스트 로드 실패: {e}")
            raise RuntimeError(f"Failed to load public context: {e}")
    
    @classmethod
    def get_public_key_bytes(cls) -> bytes:
        """공개키 바이트 반환 (API용)"""
        
        if not cls.PUBLIC_KEY_FILE.exists():
            # 공개키 파일이 없으면 마스터에서 추출
            if not cls.MASTER_KEY_FILE.exists():
                raise FileNotFoundError("키 파일이 없습니다. 키 초기화 필요")
            
            logger.warning("공개키 파일 없음 - 마스터 키에서 추출 중...")
            master_context = cls.load_master_context()
            public_bytes = master_context.serialize(save_secret_key=False)
            
            # 추출한 공개키 저장
            with open(cls.PUBLIC_KEY_FILE, "wb") as f:
                f.write(public_bytes)
            
            return public_bytes
        
        with open(cls.PUBLIC_KEY_FILE, "rb") as f:
            return f.read()
    
    @classmethod
    def verify_key_consistency(cls) -> bool:
        """키 일관성 검증 (테스트용)"""
        
        try:
            # 마스터 컨텍스트로 암호화
            master_context = cls.load_master_context()
            test_value = 42.123456
            
            encrypted_vector = ts.ckks_vector(master_context, [test_value])
            encrypted_bytes = encrypted_vector.serialize()
            
            # 동일한 마스터 컨텍스트로 복호화
            decrypted_vector = ts.ckks_vector_from(master_context, encrypted_bytes)
            decrypted_value = decrypted_vector.decrypt()[0]
            
            # 오차 계산
            error = abs(decrypted_value - test_value) / test_value * 100
            
            if error < 0.01:  # 0.01% 미만
                logger.success(f"✅ 키 일관성 검증 성공: 오차 {error:.6f}%")
                return True
            else:
                logger.error(f"❌ 키 일관성 검증 실패: 오차 {error:.2f}%")
                return False
                
        except Exception as e:
            logger.error(f"키 일관성 검증 중 오류: {e}")
            return False
    
    @classmethod
    def cleanup_keys(cls) -> None:
        """키 파일 삭제 (주의: 테스트용)"""
        
        if cls.MASTER_KEY_FILE.exists():
            cls.MASTER_KEY_FILE.unlink()
            logger.warning(f"마스터 키 삭제됨: {cls.MASTER_KEY_FILE}")
        
        if cls.PUBLIC_KEY_FILE.exists():
            cls.PUBLIC_KEY_FILE.unlink()
            logger.warning(f"공개키 삭제됨: {cls.PUBLIC_KEY_FILE}")
    
    @classmethod
    def get_key_info(cls) -> dict:
        """키 정보 반환"""
        
        info = {
            "key_directory": str(cls.KEY_DIR),
            "master_key_exists": cls.MASTER_KEY_FILE.exists(),
            "public_key_exists": cls.PUBLIC_KEY_FILE.exists(),
            "parameters": {
                "poly_modulus_degree": cls.POLY_MODULUS_DEGREE,
                "coeff_mod_bit_sizes": cls.COEFF_MOD_BIT_SIZES,
                "global_scale": cls.GLOBAL_SCALE
            }
        }
        
        if cls.MASTER_KEY_FILE.exists():
            stat = cls.MASTER_KEY_FILE.stat()
            info["master_key_size"] = stat.st_size
            info["master_key_modified"] = time.ctime(stat.st_mtime)
        
        if cls.PUBLIC_KEY_FILE.exists():
            stat = cls.PUBLIC_KEY_FILE.stat()
            info["public_key_size"] = stat.st_size
            info["public_key_modified"] = time.ctime(stat.st_mtime)
        
        return info


# 서버 시작 시 실행
if __name__ == "__main__":
    # 키 초기화 테스트
    logger.info("CKKS 키 관리자 테스트")
    
    # 1. 키 초기화
    CKKSKeyManager.initialize_keys(force_regenerate=False)
    
    # 2. 키 정보 확인
    info = CKKSKeyManager.get_key_info()
    logger.info(f"키 정보: {info}")
    
    # 3. 일관성 검증
    if CKKSKeyManager.verify_key_consistency():
        logger.success("키 일관성 테스트 통과")
    else:
        logger.error("키 일관성 테스트 실패")