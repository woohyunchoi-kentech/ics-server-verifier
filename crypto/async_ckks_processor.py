"""100개 센서 동시 요청 처리를 위한 AsyncIO 기반 CKKS 프로세서"""
import asyncio
import time
import gc
from typing import Dict, Any, Optional, List
from dataclasses import dataclass
from concurrent.futures import ThreadPoolExecutor
from loguru import logger
import psutil

from crypto.ckks_verifier import CKKSVerifier, CKKSResult, GLOBAL_CONTEXT_MANAGER
from config.settings import PerformanceConfig, SENSOR_RANGES
from monitoring.performance import get_performance_monitor

@dataclass
class CKKSRequest:
    """CKKS 요청 데이터"""
    request_id: str
    context_id: str
    encrypted_data: str
    sensor_id: Optional[str] = None
    timestamp: Optional[float] = None
    metadata: Optional[Dict[str, Any]] = None

@dataclass
class CKKSResponse:
    """CKKS 응답 데이터"""
    request_id: str
    success: bool
    result: Optional[CKKSResult] = None
    error_message: Optional[str] = None
    processing_time_ms: float = 0.0
    queue_time_ms: float = 0.0

class AsyncCKKSProcessor:
    """100개 센서 동시 처리를 위한 비동기 CKKS 프로세서"""
    
    def __init__(self, config: Optional[PerformanceConfig] = None):
        self.config = config or PerformanceConfig()
        self.verifier = CKKSVerifier()
        self.performance_monitor = get_performance_monitor()
        
        # 동시 요청 제한 (세마포어)
        self.semaphore = asyncio.Semaphore(self.config.max_concurrent_ckks)
        
        # 스레드 풀 (CPU 집약적 작업용)
        self.thread_pool = ThreadPoolExecutor(
            max_workers=self.config.thread_pool_size,
            thread_name_prefix="CKKS-Worker"
        )
        
        # 요청 큐 및 상태
        self.request_queue = asyncio.Queue(maxsize=self.config.request_queue_size)
        self.active_requests: Dict[str, CKKSRequest] = {}
        self.request_counter = 0
        self.processed_counter = 0
        
        # 메모리 관리
        self.last_gc_time = time.time()
        self.gc_counter = 0
        
        logger.info(f"AsyncCKKSProcessor initialized with {self.config.max_concurrent_ckks} concurrent limit")
    
    async def process_request(self, request: CKKSRequest) -> CKKSResponse:
        """단일 CKKS 요청 비동기 처리"""
        start_time = time.perf_counter()
        queue_start = time.perf_counter()
        
        async with self.semaphore:  # 동시 요청 수 제한
            queue_time = (time.perf_counter() - queue_start) * 1000
            
            # 활성 요청 추가
            self.active_requests[request.request_id] = request
            processing_start = time.perf_counter()
            
            try:
                # CPU 집약적 복호화 작업을 스레드 풀에서 실행
                loop = asyncio.get_event_loop()
                result = await loop.run_in_executor(
                    self.thread_pool,
                    self._decrypt_in_thread,
                    request
                )
                
                processing_time = (time.perf_counter() - processing_start) * 1000
                total_time = (time.perf_counter() - start_time) * 1000
                
                # 성공 응답 생성
                response = CKKSResponse(
                    request_id=request.request_id,
                    success=True,
                    result=result,
                    processing_time_ms=processing_time,
                    queue_time_ms=queue_time
                )
                
                # 성능 모니터링
                self.performance_monitor.record_request('ckks', total_time, success=True)
                
                logger.debug(f"CKKS request {request.request_id} processed in {total_time:.2f}ms")
                
            except Exception as e:
                processing_time = (time.perf_counter() - processing_start) * 1000
                total_time = (time.perf_counter() - start_time) * 1000
                
                logger.error(f"CKKS processing failed for {request.request_id}: {e}")
                
                response = CKKSResponse(
                    request_id=request.request_id,
                    success=False,
                    error_message=str(e),
                    processing_time_ms=processing_time,
                    queue_time_ms=queue_time
                )
                
                # 에러 모니터링
                self.performance_monitor.record_request('ckks', total_time, success=False)
                
            finally:
                # 활성 요청에서 제거
                self.active_requests.pop(request.request_id, None)
                self.processed_counter += 1
                
                # 주기적 메모리 정리
                await self._maybe_run_gc()
        
        return response
    
    def _decrypt_in_thread(self, request: CKKSRequest) -> CKKSResult:
        """스레드 풀에서 실행되는 복호화 작업"""
        try:
            # 센서 범위 검증 (선택적)
            if request.sensor_id and request.sensor_id in SENSOR_RANGES:
                sensor_range = SENSOR_RANGES[request.sensor_id]
                logger.debug(f"Using sensor range for {request.sensor_id}: {sensor_range}")
            
            # CKKS 복호화 수행
            result = self.verifier.decrypt_value_by_id(
                context_id=request.context_id,
                encrypted_data=request.encrypted_data
            )
            
            # 컨텍스트 캐시 히트 기록
            self.performance_monitor.record_cache_hit(hit=True)
            
            return result
            
        except Exception as e:
            # 컨텍스트 캐시 미스 기록
            self.performance_monitor.record_cache_hit(hit=False)
            raise e
    
    async def process_batch(self, requests: List[CKKSRequest]) -> List[CKKSResponse]:
        """다수 CKKS 요청 배치 처리 (100개 센서 동시 지원)"""
        if len(requests) > self.config.max_concurrent_ckks:
            logger.warning(f"Batch size {len(requests)} exceeds limit {self.config.max_concurrent_ckks}")
        
        start_time = time.perf_counter()
        
        # 모든 요청을 비동기로 동시 처리
        tasks = [
            self.process_request(request)
            for request in requests
        ]
        
        try:
            # 타임아웃과 함께 모든 작업 완료 대기
            responses = await asyncio.wait_for(
                asyncio.gather(*tasks, return_exceptions=True),
                timeout=self.config.processing_timeout
            )
            
            # 예외 처리된 응답들을 에러 응답으로 변환
            processed_responses = []
            for i, response in enumerate(responses):
                if isinstance(response, Exception):
                    error_response = CKKSResponse(
                        request_id=requests[i].request_id,
                        success=False,
                        error_message=str(response)
                    )
                    processed_responses.append(error_response)
                else:
                    processed_responses.append(response)
            
            batch_time = (time.perf_counter() - start_time) * 1000
            success_count = sum(1 for r in processed_responses if r.success)
            
            logger.info(f"Processed batch of {len(requests)} requests in {batch_time:.2f}ms "
                       f"({success_count} successful)")
            
            return processed_responses
            
        except asyncio.TimeoutError:
            logger.error(f"Batch processing timeout after {self.config.processing_timeout}s")
            
            # 타임아웃된 요청들에 대한 에러 응답 생성
            timeout_responses = [
                CKKSResponse(
                    request_id=req.request_id,
                    success=False,
                    error_message="Processing timeout"
                )
                for req in requests
            ]
            return timeout_responses
    
    async def _maybe_run_gc(self):
        """주기적 가비지 컬렉션 (메모리 누수 방지)"""
        self.gc_counter += 1
        
        if self.gc_counter >= self.config.gc_interval:
            current_time = time.time()
            
            # 메모리 사용량 체크
            memory_percent = psutil.virtual_memory().percent
            
            if memory_percent > 70 or (current_time - self.last_gc_time) > 300:  # 70% 초과 또는 5분마다
                gc.collect()
                self.last_gc_time = current_time
                self.gc_counter = 0
                
                logger.debug(f"Garbage collection completed. Memory usage: {memory_percent:.1f}%")
    
    async def get_status(self) -> Dict[str, Any]:
        """프로세서 상태 반환"""
        memory = psutil.virtual_memory()
        
        return {
            "active_requests": len(self.active_requests),
            "processed_total": self.processed_counter,
            "queue_size": self.request_queue.qsize(),
            "semaphore_available": self.semaphore._value,
            "thread_pool_active": len([t for t in self.thread_pool._threads if t.is_alive()]),
            "memory_usage": {
                "used_mb": memory.used / (1024 * 1024),
                "percent": memory.percent,
                "available_mb": memory.available / (1024 * 1024)
            },
            "performance": {
                "max_concurrent": self.config.max_concurrent_ckks,
                "thread_pool_size": self.config.thread_pool_size,
                "queue_capacity": self.config.request_queue_size
            }
        }
    
    def shutdown(self):
        """프로세서 종료"""
        logger.info("Shutting down AsyncCKKSProcessor...")
        
        # 스레드 풀 정리
        self.thread_pool.shutdown(wait=True, timeout=30)
        
        # 활성 요청 정리
        self.active_requests.clear()
        
        logger.success("AsyncCKKSProcessor shutdown completed")

# 전역 비동기 CKKS 프로세서 인스턴스
GLOBAL_ASYNC_CKKS_PROCESSOR = None

def get_async_ckks_processor() -> AsyncCKKSProcessor:
    """전역 비동기 CKKS 프로세서 반환"""
    global GLOBAL_ASYNC_CKKS_PROCESSOR
    
    if GLOBAL_ASYNC_CKKS_PROCESSOR is None:
        GLOBAL_ASYNC_CKKS_PROCESSOR = AsyncCKKSProcessor()
        logger.info("Global AsyncCKKSProcessor created")
    
    return GLOBAL_ASYNC_CKKS_PROCESSOR