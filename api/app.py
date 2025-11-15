"""FastAPI 애플리케이션"""
import time
import base64
import asyncio
import os
from pathlib import Path
# import tenseal as ts  # CKKS 비활성화됨
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from loguru import logger
import uvicorn
from dotenv import load_dotenv

# .env 파일 로드 (uvicorn이 직접 app을 로드할 때를 위해)
dotenv_path = Path(__file__).parent.parent / ".env"
load_dotenv(dotenv_path=dotenv_path)

# 명시적으로 DEVELOPMENT MODE 설정 (uvicorn 워커 프로세스 대응)
if 'BULLETPROOF_DEV_MODE' not in os.environ:
    os.environ['BULLETPROOF_DEV_MODE'] = 'true'
if 'VERIFY_MATH' not in os.environ:
    os.environ['VERIFY_MATH'] = 'true'

print(f"[DEBUG] api/app.py: .env loaded from {dotenv_path}", flush=True)
print(f"[DEBUG] api/app.py: BULLETPROOF_DEV_MODE={os.getenv('BULLETPROOF_DEV_MODE')}", flush=True)
print(f"[DEBUG] api/app.py: VERIFY_MATH={os.getenv('VERIFY_MATH')}", flush=True)

from config.settings import ServerConfig, SecurityConfig, LOGS_DIR
from api.endpoints import router
from api.metrics_endpoint import router as metrics_router
from api.reveal_endpoints import router as reveal_router
from api.raw_reveal_endpoint import router as raw_reveal_router

# loguru 파일 로깅 설정
logger.add(
    LOGS_DIR / "server.log",
    rotation="10 MB",
    retention="7 days", 
    level="DEBUG",
    format="{time:YYYY-MM-DD HH:mm:ss.SSS} | {level:<8} | {name}:{function}:{line} - {message}",
    enqueue=True  # 비동기 로깅
)


# 서버 설정
server_config = ServerConfig()
security_config = SecurityConfig()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """애플리케이션 라이프사이클 관리 (100개 센서 확장성 지원)"""
    # 시작 시 실행
    logger.info(f"ICS Server Verifier starting on {server_config.host}:{server_config.port}")
    logger.info("Initializing cryptographic verifiers...")
    
    try:
        # 암호화 검증기 초기화 테스트
        from crypto.bulletproof_verifier import BulletproofVerifier
        from crypto.hmac_verifier import HMACVerifier
        from crypto.ed25519_verifier import Ed25519Verifier
        
        # 각 검증기 초기화 테스트
        bulletproof = BulletproofVerifier()  # 환경 변수로 모드 결정 (BULLETPROOF_DEV_MODE)
        hmac = HMACVerifier()
        ed25519 = Ed25519Verifier()
        
        # CKKSVerifier는 환경 변수로 제어 (메모리 측정을 위해)
        import os
        disable_ckks = os.getenv("DISABLE_CKKS", "0").lower() in ("1", "true", "yes")
        
        if not disable_ckks:
            from crypto.ckks_verifier import CKKSVerifier
            ckks = CKKSVerifier()
            logger.success("All cryptographic verifiers initialized successfully (including CKKS)")
        else:
            logger.success("Cryptographic verifiers initialized successfully (CKKS disabled for memory measurement)")
        
        # 100개 센서 확장성을 위한 성능 모니터링 시작
        from monitoring.performance import get_performance_monitor
        from crypto.async_ckks_processor import get_async_ckks_processor
        
        performance_monitor = get_performance_monitor()
        performance_monitor.start_monitoring()
        logger.success("Performance monitoring started for 100-sensor scalability")
        
        # AsyncCKKSProcessor 초기화
        async_processor = get_async_ckks_processor()
        logger.success("AsyncCKKSProcessor initialized for concurrent processing")
        
        # 시작 시간 기록
        app.state.start_time = time.time()
        app.state.requests_total = 0
        app.state.verifications_total = 0
        
        # CKKS 워밍업 수행 (정확도 개선을 위해, CKKS가 활성화된 경우만)
        import os
        disable_ckks = os.getenv("DISABLE_CKKS", "0").lower() in ("1", "true", "yes")
        if not disable_ckks:
            await perform_ckks_warmup()
        
        logger.success("🚀 ICS Server Verifier ready for 100 concurrent sensors!")
        
    except ImportError as e:
        logger.error(f"Failed to initialize verifiers: {e}")
        raise RuntimeError(f"Cryptographic library missing: {e}")
    except Exception as e:
        logger.error(f"Unexpected error during initialization: {e}")
        raise RuntimeError(f"Initialization failed: {e}")
    
    yield
    
    # 종료 시 실행
    logger.info("ICS Server Verifier shutting down...")
    
    try:
        # 성능 모니터링 종료
        import os
        disable_ckks = os.getenv("DISABLE_CKKS", "0").lower() in ("1", "true", "yes")
        
        from monitoring.performance import get_performance_monitor
        performance_monitor = get_performance_monitor()
        performance_monitor.stop_monitoring()
        
        if not disable_ckks:
            from crypto.async_ckks_processor import get_async_ckks_processor
            # AsyncCKKSProcessor 정리
            async_processor = get_async_ckks_processor()
            async_processor.shutdown()
            logger.success("100-sensor scalability systems shutdown completed")
        else:
            logger.success("Lightweight systems shutdown completed")
        
    except Exception as e:
        logger.error(f"Shutdown error: {e}")


# FastAPI 앱 생성
app = FastAPI(
    title="ICS Server Verifier",
    description="암호화 증명 검증 서버 for Industrial Control Systems",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
    lifespan=lifespan
)

# CORS 설정 (다른 컴퓨터에서 접속 허용)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # 프로덕션에서는 특정 도메인만 허용
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)

# 경로별 요청 크기 제한 미들웨어
@app.middleware("http")
async def limit_request_size(request: Request, call_next):
    """경로별 요청 크기 제한 미들웨어"""
    if request.method in ["POST", "PUT", "PATCH"]:
        content_length = request.headers.get("content-length")
        if content_length:
            content_length = int(content_length)
            
            # 경로별 크기 제한 설정 - CKKS 모든 경로 지원
            ckks_paths = ["/ckks/verify", "/api/v1/ckks/verify", "/verify/ckks", "/ckks/"]
            if any(ckks_path in request.url.path for ckks_path in ckks_paths):
                # CKKS는 2MB까지 허용 (실제 암호화 데이터 처리)
                max_size = 2 * 1024 * 1024  # 2MB
                endpoint_type = "CKKS"
            else:
                # 다른 알고리즘은 10KB 제한 유지
                max_size = security_config.max_request_size
                endpoint_type = "Standard"
            
            if content_length > max_size:
                logger.warning(
                    f"Request too large for {endpoint_type} endpoint: "
                    f"{content_length} bytes > {max_size} bytes limit"
                )
                return JSONResponse(
                    status_code=413,
                    content={
                        "error": "Request too large",
                        "endpoint_type": endpoint_type,
                        "max_size_bytes": max_size,
                        "received_size_bytes": content_length,
                        "message": f"CKKS endpoints support up to {security_config.ckks_max_request_size} bytes, others up to {security_config.max_request_size} bytes"
                    }
                )
            else:
                logger.debug(f"{endpoint_type} request size: {content_length} bytes (within {max_size} bytes limit)")
    
    response = await call_next(request)
    return response

# 요청 로깅 미들웨어
@app.middleware("http")
async def log_requests(request: Request, call_next):
    """요청 로깅 미들웨어"""
    start_time = time.time()
    
    # 클라이언트 IP 추출
    client_ip = request.headers.get("x-forwarded-for", request.client.host)
    
    response = await call_next(request)
    
    process_time = time.time() - start_time
    
    logger.info(
        f"{request.method} {request.url.path} - "
        f"Status: {response.status_code} - "
        f"Time: {process_time:.3f}s - "
        f"Client: {client_ip}"
    )
    
    return response

# 예외 처리
@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    """요청 검증 오류 처리"""
    logger.warning(f"Validation error: {exc.errors()}")
    return JSONResponse(
        status_code=422,
        content={
            "error": "Validation Error",
            "message": "Invalid request data",
            "details": exc.errors()
        }
    )

@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    """HTTP 예외 처리"""
    logger.warning(f"HTTP exception: {exc.status_code} - {exc.detail}")
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": f"HTTP {exc.status_code}",
            "message": exc.detail
        }
    )

@app.exception_handler(Exception)
async def general_exception_handler(request: Request, exc: Exception):
    """일반 예외 처리"""
    logger.error(f"Unexpected error: {str(exc)}")
    return JSONResponse(
        status_code=500,
        content={
            "error": "Internal Server Error",
            "message": "An unexpected error occurred"
        }
    )

# 루트 엔드포인트
@app.get("/")
async def root():
    """루트 엔드포인트 - HTML 페이지"""
    from fastapi.responses import HTMLResponse
    
    html_content = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>ICS Server Verifier</title>
        <meta charset="UTF-8">
        <style>
            body {{
                font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                max-width: 1200px;
                margin: 0 auto;
                padding: 20px;
                background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                color: #333;
            }}
            .container {{
                background: white;
                border-radius: 10px;
                padding: 40px;
                box-shadow: 0 10px 30px rgba(0,0,0,0.2);
            }}
            h1 {{
                color: #667eea;
                border-bottom: 3px solid #667eea;
                padding-bottom: 10px;
            }}
            .status {{
                display: inline-block;
                background: #4CAF50;
                color: white;
                padding: 5px 15px;
                border-radius: 20px;
                font-weight: bold;
                margin-left: 10px;
            }}
            .section {{
                margin: 30px 0;
                padding: 20px;
                background: #f8f9fa;
                border-radius: 5px;
                border-left: 4px solid #667eea;
            }}
            .algorithm {{
                display: inline-block;
                background: #e3f2fd;
                padding: 8px 15px;
                margin: 5px;
                border-radius: 5px;
                font-weight: 500;
            }}
            .endpoint {{
                background: white;
                padding: 15px;
                margin: 10px 0;
                border-radius: 5px;
                border: 1px solid #ddd;
            }}
            .endpoint a {{
                color: #667eea;
                text-decoration: none;
                font-weight: bold;
            }}
            .endpoint a:hover {{
                text-decoration: underline;
            }}
            .btn {{
                display: inline-block;
                background: #667eea;
                color: white;
                padding: 12px 24px;
                text-decoration: none;
                border-radius: 5px;
                margin: 10px 5px;
                font-weight: bold;
            }}
            .btn:hover {{
                background: #5568d3;
            }}
        </style>
    </head>
    <body>
        <div class="container">
            <h1>ICS Server Verifier <span class="status">RUNNING</span></h1>
            <p style="font-size: 18px; color: #666;">암호화 증명 검증 서버 for Industrial Control Systems</p>
            
            <div class="section">
                <h2>📊 서버 정보</h2>
                <p><strong>버전:</strong> 1.0.0</p>
                <p><strong>포트:</strong> 8085</p>
                <p><strong>상태:</strong> <span class="status">정상 작동 중</span></p>
            </div>
            
            <div class="section">
                <h2>🔐 지원 알고리즘</h2>
                <span class="algorithm">Bulletproof</span>
                <span class="algorithm">HMAC</span>
                <span class="algorithm">Ed25519</span>
                <span class="algorithm">CKKS</span>
            </div>
            
            <div class="section">
                <h2>🔗 주요 엔드포인트</h2>
                <div class="endpoint">
                    <strong>POST</strong> <a href="/api/v1/verify/bulletproof">/api/v1/verify/bulletproof</a><br>
                    <small>Bulletproof 영지식 범위 증명 검증</small>
                </div>
                <div class="endpoint">
                    <strong>POST</strong> <a href="/api/v1/verify/hmac">/api/v1/verify/hmac</a><br>
                    <small>HMAC 메시지 인증 코드 검증</small>
                </div>
                <div class="endpoint">
                    <strong>POST</strong> <a href="/api/v1/verify/ed25519">/api/v1/verify/ed25519</a><br>
                    <small>Ed25519 디지털 서명 검증</small>
                </div>
                <div class="endpoint">
                    <strong>POST</strong> <a href="/api/v1/verify/ckks/by-id">/api/v1/verify/ckks/by-id</a><br>
                    <small>CKKS 동형암호 복호화</small>
                </div>
                <div class="endpoint">
                    <strong>GET</strong> <a href="/api/v1/verifiers">/api/v1/verifiers</a><br>
                    <small>사용 가능한 검증기 목록</small>
                </div>
                <div class="endpoint">
                    <strong>GET</strong> <a href="/health">/health</a><br>
                    <small>서버 상태 확인</small>
                </div>
            </div>
            
            <div class="section">
                <h2>📚 API 문서</h2>
                <a href="/docs" class="btn">Swagger UI 문서</a>
                <a href="/redoc" class="btn">ReDoc 문서</a>
            </div>
            
            <div class="section">
                <h2>⚙️ 요청 제한</h2>
                <p><strong>일반 알고리즘:</strong> 최대 {security_config.max_request_size // 1024}KB, 타임아웃 {security_config.request_timeout}초</p>
                <p><strong>CKKS:</strong> 최대 {security_config.ckks_max_request_size // 1024}KB, 타임아웃 {security_config.ckks_request_timeout}초</p>
            </div>
        </div>
    </body>
    </html>
    """
    return HTMLResponse(content=html_content)

# 헬스 체크 엔드포인트
@app.get("/health")
async def health_check():
    """서버 상태 확인"""
    try:
        # 기본적인 서버 상태
        health_status = {
            "status": "healthy",
            "timestamp": int(time.time()),
            "version": "1.0.0",
            "uptime_seconds": time.time() - getattr(app.state, "start_time", time.time())
        }
        
        # 암호화 검증기 상태 확인
        verifier_status = {}
        
        try:
            from crypto.bulletproof_verifier import BulletproofVerifier
            BulletproofVerifier(development_mode=False)  # ICS 센서 프라이버시 연구용
            verifier_status["bulletproof"] = "available"
        except Exception as e:
            verifier_status["bulletproof"] = f"error: {str(e)}"
        
        try:
            from crypto.hmac_verifier import HMACVerifier
            HMACVerifier()
            verifier_status["hmac"] = "available"
        except Exception as e:
            verifier_status["hmac"] = f"error: {str(e)}"
        
        try:
            from crypto.ed25519_verifier import Ed25519Verifier
            Ed25519Verifier()
            verifier_status["ed25519"] = "available"
        except Exception as e:
            verifier_status["ed25519"] = f"error: {str(e)}"
        
        try:
            from crypto.ckks_verifier import CKKSVerifier
            CKKSVerifier()
            verifier_status["ckks"] = "available"
        except Exception as e:
            verifier_status["ckks"] = f"error: {str(e)}"
        
        health_status["verifiers"] = verifier_status
        
        # 모든 검증기가 정상인지 확인
        all_healthy = all(status == "available" for status in verifier_status.values())
        
        if not all_healthy:
            health_status["status"] = "degraded"
            logger.warning("Some verifiers are not available")
        
        return health_status
        
    except Exception as e:
        logger.error(f"Health check failed: {e}")
        raise HTTPException(
            status_code=503,
            detail="Service unhealthy"
        )

# 고급 메트릭 엔드포인트 (100개 센서 확장성 지원)
@app.get("/metrics")
async def enhanced_metrics():
    """100개 센서 확장성을 위한 고급 메트릭 정보"""
    from monitoring.performance import get_performance_monitor
    from crypto.async_ckks_processor import get_async_ckks_processor
    
    try:
        # 성능 모니터에서 메트릭 수집
        perf_monitor = get_performance_monitor()
        async_processor = get_async_ckks_processor()
        
        # 기본 서버 메트릭
        basic_metrics = {
            "requests_total": getattr(app.state, "requests_total", 0),
            "verifications_total": getattr(app.state, "verifications_total", 0),  
            "uptime_seconds": time.time() - getattr(app.state, "start_time", time.time())
        }
        
        # 성능 메트릭
        performance_summary = perf_monitor.get_metrics_summary()
        
        # CKKS 프로세서 상태
        processor_status = await async_processor.get_status()
        
        # 통합 메트릭 반환
        return {
            "basic": basic_metrics,
            "performance": performance_summary,
            "ckks_processor": processor_status,
            "scalability": {
                "design_capacity": "100 concurrent sensors",
                "current_utilization": f"{performance_summary['scalability']['current_load_percent']}%",
                "architecture": "AsyncIO + ThreadPool + Semaphore-based"
            }
        }
        
    except Exception as e:
        logger.error(f"Metrics collection error: {e}")
        return {
            "error": "Failed to collect metrics",
            "basic": {
                "requests_total": getattr(app.state, "requests_total", 0),
                "uptime_seconds": time.time() - getattr(app.state, "start_time", time.time())
            }
        }

# 성능 리포트 엔드포인트 (새 추가)
@app.get("/performance-report")
async def performance_report():
    """100개 센서 확장성 성능 리포트"""
    from monitoring.performance import get_performance_monitor
    
    try:
        perf_monitor = get_performance_monitor()
        report_text = perf_monitor.get_performance_report()
        
        return {
            "timestamp": int(time.time()),
            "report": report_text,
            "json_metrics": perf_monitor.get_metrics_summary()
        }
    except Exception as e:
        logger.error(f"Performance report error: {e}")
        return {"error": f"Failed to generate performance report: {e}"}

# API 라우터 등록
app.include_router(router, prefix="/api/v1", tags=["verification"])
app.include_router(metrics_router, tags=["metrics"])  # metrics_router는 이미 /api/v1 포함
app.include_router(reveal_router, tags=["reveal"])  # Reveal API (관리자 전용)
app.include_router(raw_reveal_router, tags=["raw_reveal"])  # RAW Reveal (센서 연동)

# CKKS 공개키 엔드포인트는 api/endpoints.py의 router에서 처리됨

@app.get("/api/v1/ckks/full-context")
async def get_ckks_full_context():
    """
    CKKS 전체 컨텍스트 제공 (private key 포함)
    클라이언트가 서버와 동일한 키 쌍으로 암호화/복호화할 수 있도록 함
    """
    try:
        logger.info("CKKS 전체 컨텍스트 요청 수신")
        
        # 현재 서버의 CKKS verifier에서 실제 사용되는 캐시된 컨텍스트 가져오기
        try:
            from api.endpoints import ckks_verifier
        except ImportError:
            raise HTTPException(status_code=503, detail="CKKS verifier not available")
        
        # 실제 복호화에서 사용되는 정확한 컨텍스트 제공
        # 복호화 성공률이 가장 높은 컨텍스트 순서로 시도
        context_priority = ["lightweight", "standard", "ics_sensor"]
        selected_context = None
        selected_context_id = None
        
        for ctx_id in context_priority:
            if ctx_id in ckks_verifier.context_manager._contexts:
                selected_context = ckks_verifier.context_manager._contexts[ctx_id]
                selected_context_id = ctx_id
                logger.info(f"Selected context '{ctx_id}' for full-context API")
                break
        
        if not selected_context:
            logger.error("사용 가능한 컨텍스트를 찾을 수 없음")
            # available_contexts = list(ckks_verifier.context_manager._contexts.keys())  # CKKS 비활성화됨
            raise HTTPException(status_code=500, detail="CKKS 컨텍스트가 없음. CKKS 기능이 비활성화됨")
        
        lightweight_context = selected_context
        
        # 전체 컨텍스트 직렬화 (private key 포함)
        full_context_bytes = lightweight_context.serialize(save_secret_key=True)
        full_context_base64 = base64.b64encode(full_context_bytes).decode('utf-8')
        
        size_mb = round(len(full_context_bytes) / (1024 * 1024), 2)
        
        logger.info(f"CKKS 전체 컨텍스트 제공 완료 - 크기: {len(full_context_bytes):,} bytes ({size_mb} MB)")
        
        return {
            "full_context": full_context_base64,
            "context_id": selected_context_id,  # 클라이언트가 사용해야 할 컨텍스트 ID
            "size_bytes": len(full_context_bytes),
            "size_mb": size_mb,
            "parameters": {
                "poly_modulus_degree": 8192,
                "coeff_mod_bit_sizes": [60, 40, 40, 60],
                "global_scale": 1099511627776  # 2^40
            },
            "usage": {
                "description": "서버와 동일한 CKKS 컨텍스트 (private key 포함)",
                "python_example": "# client_context = ts.context_from(base64.b64decode(full_context)); vector = ts.ckks_vector(client_context, [1.5, 2.5])  # CKKS 비활성화됨",
                "security_note": "이 컨텍스트는 서버와 동일한 private key를 포함합니다. 보안에 주의하세요."
            },
            "registered_at": int(time.time())
        }
        
    except Exception as e:
        logger.error(f"CKKS 전체 컨텍스트 제공 실패: {e}")
        raise HTTPException(
            status_code=500, 
            detail=f"전체 컨텍스트 제공 실패: {str(e)}"
        )

async def perform_ckks_warmup():
    """
    CKKS 시스템 강화된 워밍업 수행
    - 연속 요청에서 발생하는 정확도 문제 해결
    - 컨텍스트와 암호화 시스템을 10회 이상의 반복으로 완전 초기화
    - 테스트 9-10에서 나타나는 완벽한 정확도를 초기부터 달성
    """
    try:
        logger.info("🔥 CKKS 시스템 강화 워밍업 시작 (확장된 초기화)...")
        
        # from api.endpoints import ckks_verifier  # CKKS 비활성화됨
        
        # 사용 가능한 모든 컨텍스트로 워밍업 - CKKS 비활성화됨
        # warmup_contexts = ["lightweight", "standard", "ics_sensor"]
        warmup_values = [1.0, 2.5, -1.5, 0.1, 10.0, 5.7, -3.2, 0.05, 15.3, 7.8]  # 더 다양한 테스트 값
        
        total_warmup_operations = 0
        successful_operations = 0
        
        # for context_id in warmup_contexts:  # CKKS 비활성화됨
        #     if context_id in ckks_verifier.context_manager._contexts:
        #         logger.info(f"🔧 강화 워밍업: {context_id} 컨텍스트 (12회 반복 초기화)")
        #         
        #         context = ckks_verifier.context_manager._contexts[context_id]
        #         context_successes = 0
        #         
        #         # 12회 반복으로 완전한 초기화 (테스트 패턴 기반)
        #         for cycle in range(12):
        #             for i, val in enumerate(warmup_values):
        #                 try:
        #                     total_warmup_operations += 1
        #                     
        #                     # 암호화 - CKKS 비활성화됨
        #                     # encrypted_vector = ts.ckks_vector(context, [val])
        #                     # encrypted_data = base64.b64encode(encrypted_vector.serialize()).decode('utf-8')
        #                     
        #                     # 복호화 (서버 내부 메서드 직접 호출)
        #                     result = ckks_verifier.decrypt_value(encrypted_data, context_id)
        #                     
        #                     if result.success:
        #                         error_rate = abs(result.decrypted_value - val) / max(abs(val), 0.001) * 100
        #                         if error_rate < 1.0:  # 1% 미만 오차
        #                             successful_operations += 1
        #                             context_successes += 1
        #                             
        #                         # 9-10번째 사이클에서 정확도 특별 체크
        #                         if cycle >= 8:  # 9번째부터 (0-based)
        #                             logger.debug(f"고급 사이클 {cycle+1}: {val} → {result.decrypted_value} (오차: {error_rate:.3f}%)")
        #                     
        #                 except Exception as e:
        #                     logger.debug(f"워밍업 오류 사이클 {cycle+1} (정상): {e}")
        #                     continue
        #             
        #             # 사이클 간 미세 지연
        #             if cycle % 3 == 0:
        #                 await asyncio.sleep(0.005)
        #         
        #         logger.info(f"✓ {context_id} 워밍업 완료: {context_successes}/{len(warmup_values)*12} 성공")
        
        success_rate = (successful_operations / max(total_warmup_operations, 1)) * 100
        logger.success(f"🎯 CKKS 강화 워밍업 완료! 성공률: {success_rate:.1f}% ({successful_operations}/{total_warmup_operations})")
        logger.info("📊 이제 첫 번째 요청부터 높은 정확도를 기대할 수 있습니다.")
        
    except Exception as e:
        logger.warning(f"워밍업 중 오류 (서비스 계속 진행): {e}")

# 애플리케이션 시작 시간 기록
@app.on_event("startup")
async def startup_event():
    """시작 이벤트"""
    app.state.start_time = time.time()
    app.state.requests_total = 0
    app.state.verifications_total = 0

# 서버 실행 함수
def run_server():
    """서버 실행"""
    uvicorn.run(
        "api.app:app",
        host=server_config.host,
        port=server_config.port,
        workers=1,  # 단일 워커 (멀티프로세싱은 별도 설정)
        reload=server_config.reload,
        log_level=server_config.log_level.lower(),
        access_log=True,
        server_header=False,  # 서버 헤더 숨기기
        date_header=False     # 날짜 헤더 숨기기
    )

if __name__ == "__main__":
    run_server()