#!/usr/bin/env python3
"""ICS Server Verifier 메인 실행 파일"""

import argparse
import signal
import sys
import os
from pathlib import Path
import uvicorn
from loguru import logger
from dotenv import load_dotenv

# 프로젝트 루트 경로를 Python path에 추가
project_root = Path(__file__).parent
sys.path.insert(0, str(project_root))

# .env 파일 로드
load_dotenv(dotenv_path=project_root / ".env")

from config.settings import ServerConfig, SecurityConfig, LOGGING_CONFIG


class GracefulKiller:
    """Graceful shutdown 처리"""
    
    def __init__(self):
        self.kill_now = False
        signal.signal(signal.SIGINT, self._exit_gracefully)
        signal.signal(signal.SIGTERM, self._exit_gracefully)
    
    def _exit_gracefully(self, signum, frame):
        logger.info(f"Received signal {signum}, shutting down gracefully...")
        self.kill_now = True


def setup_logging(log_level: str = "INFO"):
    """로깅 시스템 초기화"""
    # 기존 핸들러 제거
    logger.remove()
    
    # 콘솔 로깅
    logger.add(
        sys.stderr,
        format="<green>{time:YYYY-MM-DD HH:mm:ss.SSS}</green> | <level>{level: <8}</level> | <cyan>{name}</cyan>:<cyan>{function}</cyan>:<cyan>{line}</cyan> - <level>{message}</level>",
        level=log_level.upper(),
        colorize=True
    )
    
    # 파일 로깅
    log_file = project_root / "logs" / "server.log"
    log_file.parent.mkdir(exist_ok=True)
    
    logger.add(
        str(log_file),
        format="{time:YYYY-MM-DD HH:mm:ss.SSS} | {level: <8} | {name}:{function}:{line} - {message}",
        level=log_level.upper(),
        rotation="10 MB",
        retention="7 days",
        compression="zip"
    )
    
    logger.info(f"Logging initialized with level: {log_level}")


def check_dependencies():
    """필수 라이브러리 의존성 확인"""
    missing_deps = []
    
    # petlib 확인 (Bulletproof용)
    try:
        import petlib
        logger.info("✓ petlib available")
    except ImportError:
        missing_deps.append("petlib")
        logger.error("✗ petlib missing (required for Bulletproof verification)")
    
    # cryptography 확인 (Ed25519용)
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519
        logger.info("✓ cryptography available")
    except ImportError:
        missing_deps.append("cryptography")
        logger.error("✗ cryptography missing (required for Ed25519 verification)")
    
    # TenSEAL 확인 (CKKS용) - 비활성화됨
    # try:
    #     import tenseal
    #     logger.info("✓ TenSEAL available")
    # except ImportError:
    #     missing_deps.append("tenseal")
    #     logger.error("✗ TenSEAL missing (required for CKKS verification)")
    
    # FastAPI 확인
    try:
        import fastapi
        logger.info("✓ FastAPI available")
    except ImportError:
        missing_deps.append("fastapi")
        logger.error("✗ FastAPI missing (required for web server)")
    
    if missing_deps:
        logger.error(f"Missing dependencies: {', '.join(missing_deps)}")
        logger.error("Install missing packages with: pip install -r requirements.txt")
        return False
    
    logger.success("All dependencies are available")
    return True


def parse_arguments():
    """CLI 인자 파싱"""
    server_config = ServerConfig()
    
    parser = argparse.ArgumentParser(
        description="ICS Server Verifier - 암호화 증명 검증 서버",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter
    )
    
    parser.add_argument(
        "--host",
        type=str,
        default=server_config.host,
        help="서버 바인딩 호스트"
    )
    
    parser.add_argument(
        "--port",
        type=int,
        default=server_config.port,
        help="서버 포트"
    )
    
    parser.add_argument(
        "--workers",
        type=int,
        default=server_config.workers,
        help="워커 프로세스 수"
    )
    
    parser.add_argument(
        "--reload",
        action="store_true",
        default=server_config.reload,
        help="개발 모드 (코드 변경 시 자동 재시작)"
    )
    
    parser.add_argument(
        "--log-level",
        type=str,
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
        default=server_config.log_level.upper(),
        help="로그 레벨"
    )
    
    parser.add_argument(
        "--access-log",
        action="store_true",
        default=False,
        help="HTTP 액세스 로그 활성화"
    )
    
    parser.add_argument(
        "--check-deps",
        action="store_true",
        help="의존성 확인 후 종료"
    )
    
    parser.add_argument(
        "--version",
        action="version",
        version="ICS Server Verifier v1.0.0"
    )
    
    return parser.parse_args()


def print_banner():
    """시작 배너 출력"""
    banner = """
╔═══════════════════════════════════════════════════════════════╗
║                    ICS Server Verifier                       ║
║                         v1.0.0                               ║
║                                                               ║
║  암호화 증명 검증 서버 for Industrial Control Systems          ║
║                                                               ║
║  Supported Algorithms:                                        ║
║  • Bulletproof (Zero-Knowledge Range Proofs)                 ║
║  • HMAC (Message Authentication Codes)                       ║
║  • Ed25519 (Digital Signatures)                              ║
║  • CKKS (Homomorphic Encryption)                             ║
╚═══════════════════════════════════════════════════════════════╝
    """
    print(banner)


def main():
    """메인 함수"""
    # CLI 인자 파싱
    args = parse_arguments()
    
    # 로깅 초기화
    setup_logging(args.log_level)
    
    # 배너 출력
    print_banner()
    
    # 의존성 확인만 실행하고 종료
    if args.check_deps:
        logger.info("Checking dependencies...")
        if check_dependencies():
            logger.success("All dependencies satisfied")
            sys.exit(0)
        else:
            logger.error("Dependencies check failed")
            sys.exit(1)
    
    # Graceful shutdown 핸들러
    killer = GracefulKiller()
    
    try:
        # 의존성 확인
        logger.info("Checking dependencies...")
        if not check_dependencies():
            logger.error("Dependencies check failed. Use --check-deps for details.")
            sys.exit(1)
        
        # 설정 정보 출력
        logger.info(f"Server configuration:")
        logger.info(f"  Host: {args.host}")
        logger.info(f"  Port: {args.port}")
        logger.info(f"  Workers: {args.workers}")
        logger.info(f"  Reload: {args.reload}")
        logger.info(f"  Log Level: {args.log_level}")
        logger.info(f"  Access Log: {args.access_log}")
        
        # 환경변수 확인
        hmac_key = os.getenv("HMAC_SECRET_KEY") or os.getenv("HMAC_SECRET_KEY_STRING")
        if not hmac_key:
            logger.warning("HMAC_SECRET_KEY not set - using default insecure key")
            logger.warning("Set HMAC_SECRET_KEY environment variable for production")
        
        # 서버 시작
        logger.info("Starting ICS Server Verifier...")
        
        uvicorn.run(
            "api.app:app",
            host=args.host,
            port=args.port,
            workers=args.workers if not args.reload else 1,  # reload 모드에서는 단일 워커
            reload=args.reload,
            log_level=args.log_level.lower(),
            access_log=args.access_log,
            server_header=False,  # 서버 헤더 숨기기
            date_header=False,    # 날짜 헤더 숨기기
            use_colors=True,
            loop="uvloop" if not args.reload else "auto",  # 성능 최적화
        )
        
    except KeyboardInterrupt:
        logger.info("Received keyboard interrupt (Ctrl+C)")
        
    except Exception as e:
        logger.error(f"Server startup failed: {e}")
        sys.exit(1)
        
    finally:
        if killer.kill_now:
            logger.info("Server shutdown completed")
        else:
            logger.info("Server stopped")


if __name__ == "__main__":
    main()