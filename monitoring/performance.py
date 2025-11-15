"""100개 센서 확장성을 위한 성능 모니터링 시스템"""
import time
import psutil
import asyncio
import threading
from typing import Dict, List, Optional
from dataclasses import dataclass, field
from collections import deque, defaultdict
from datetime import datetime
from loguru import logger
import gc
import json

@dataclass
class PerformanceMetrics:
    """성능 메트릭 데이터 클래스"""
    timestamp: float = field(default_factory=time.time)
    
    # CPU/메모리 메트릭
    cpu_percent: float = 0.0
    memory_used_mb: float = 0.0
    memory_percent: float = 0.0
    
    # 요청 처리 메트릭  
    requests_per_second: float = 0.0
    active_requests: int = 0
    queued_requests: int = 0
    
    # 응답 시간 메트릭
    avg_response_time_ms: float = 0.0
    p95_response_time_ms: float = 0.0
    p99_response_time_ms: float = 0.0
    
    # CKKS 전용 메트릭
    ckks_requests_per_second: float = 0.0
    ckks_avg_processing_ms: float = 0.0
    ckks_context_cache_hits: int = 0
    ckks_context_cache_misses: int = 0
    
    # 에러 메트릭
    total_errors: int = 0
    error_rate: float = 0.0

class PerformanceMonitor:
    """실시간 성능 모니터링 시스템"""
    
    def __init__(self, update_interval: int = 5):
        self.update_interval = update_interval
        self.is_monitoring = False
        self.monitor_thread: Optional[threading.Thread] = None
        
        # 메트릭 히스토리 (최근 1시간)
        self.metrics_history: deque = deque(maxlen=720)  # 5초 간격 * 720 = 1시간
        
        # 응답 시간 히스토그램 (최근 1000개 요청)
        self.response_times: deque = deque(maxlen=1000)
        self.ckks_processing_times: deque = deque(maxlen=1000)
        
        # 요청 카운터
        self.request_counter = defaultdict(int)
        self.error_counter = defaultdict(int)
        self.last_reset_time = time.time()
        
        # 실시간 메트릭
        self.current_metrics = PerformanceMetrics()
        self._lock = threading.RLock()
        
        # 캐시 메트릭
        self.cache_hits = 0
        self.cache_misses = 0
        
        logger.info("PerformanceMonitor initialized for 100-sensor scalability")
    
    def start_monitoring(self):
        """백그라운드 모니터링 시작"""
        if self.is_monitoring:
            return
            
        self.is_monitoring = True
        self.monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self.monitor_thread.start()
        logger.success("Performance monitoring started")
    
    def stop_monitoring(self):
        """모니터링 중지"""
        self.is_monitoring = False
        if self.monitor_thread:
            self.monitor_thread.join(timeout=5)
        logger.info("Performance monitoring stopped")
    
    def _monitor_loop(self):
        """모니터링 루프 (백그라운드 스레드)"""
        while self.is_monitoring:
            try:
                # 시스템 메트릭 수집
                cpu_percent = psutil.cpu_percent(interval=1)
                memory = psutil.virtual_memory()
                
                # 요청 메트릭 계산
                current_time = time.time()
                time_elapsed = current_time - self.last_reset_time
                
                with self._lock:
                    # RPS 계산
                    total_requests = sum(self.request_counter.values())
                    rps = total_requests / time_elapsed if time_elapsed > 0 else 0
                    
                    ckks_requests = self.request_counter.get('ckks', 0)
                    ckks_rps = ckks_requests / time_elapsed if time_elapsed > 0 else 0
                    
                    # 응답 시간 통계
                    if self.response_times:
                        sorted_times = sorted(self.response_times)
                        avg_response = sum(sorted_times) / len(sorted_times)
                        p95_index = int(0.95 * len(sorted_times))
                        p99_index = int(0.99 * len(sorted_times))
                        p95_response = sorted_times[p95_index] if p95_index < len(sorted_times) else 0
                        p99_response = sorted_times[p99_index] if p99_index < len(sorted_times) else 0
                    else:
                        avg_response = p95_response = p99_response = 0
                    
                    # CKKS 처리 시간
                    ckks_avg = sum(self.ckks_processing_times) / len(self.ckks_processing_times) if self.ckks_processing_times else 0
                    
                    # 에러율 계산
                    total_errors = sum(self.error_counter.values())
                    error_rate = (total_errors / total_requests * 100) if total_requests > 0 else 0
                    
                    # 메트릭 객체 생성
                    metrics = PerformanceMetrics(
                        timestamp=current_time,
                        cpu_percent=cpu_percent,
                        memory_used_mb=memory.used / (1024 * 1024),
                        memory_percent=memory.percent,
                        requests_per_second=rps,
                        avg_response_time_ms=avg_response,
                        p95_response_time_ms=p95_response, 
                        p99_response_time_ms=p99_response,
                        ckks_requests_per_second=ckks_rps,
                        ckks_avg_processing_ms=ckks_avg,
                        ckks_context_cache_hits=self.cache_hits,
                        ckks_context_cache_misses=self.cache_misses,
                        total_errors=total_errors,
                        error_rate=error_rate
                    )
                    
                    self.current_metrics = metrics
                    self.metrics_history.append(metrics)
                
                # 매 5분마다 카운터 리셋 및 GC
                if time_elapsed > 300:  # 5분
                    self._reset_counters()
                    gc.collect()  # 메모리 누수 방지
                
                # 성능 경고 체크
                self._check_performance_alerts(metrics)
                
                time.sleep(self.update_interval)
                
            except Exception as e:
                logger.error(f"Performance monitoring error: {e}")
                time.sleep(self.update_interval)
    
    def record_request(self, request_type: str, processing_time_ms: float, success: bool = True):
        """요청 처리 기록"""
        with self._lock:
            self.request_counter[request_type] += 1
            self.response_times.append(processing_time_ms)
            
            if request_type == 'ckks':
                self.ckks_processing_times.append(processing_time_ms)
            
            if not success:
                self.error_counter[request_type] += 1
    
    def record_cache_hit(self, hit: bool = True):
        """캐시 히트/미스 기록"""
        with self._lock:
            if hit:
                self.cache_hits += 1
            else:
                self.cache_misses += 1
    
    def _reset_counters(self):
        """카운터 리셋 (5분마다)"""
        self.request_counter.clear()
        self.error_counter.clear()
        self.last_reset_time = time.time()
        self.cache_hits = 0
        self.cache_misses = 0
        logger.debug("Performance counters reset")
    
    def _check_performance_alerts(self, metrics: PerformanceMetrics):
        """성능 경고 체크"""
        # CPU 과부하 경고
        if metrics.cpu_percent > 90:
            logger.warning(f"High CPU usage: {metrics.cpu_percent:.1f}%")
        
        # 메모리 과부하 경고  
        if metrics.memory_percent > 85:
            logger.warning(f"High memory usage: {metrics.memory_percent:.1f}%")
        
        # 응답 시간 경고
        if metrics.p95_response_time_ms > 5000:  # 5초
            logger.warning(f"High response time P95: {metrics.p95_response_time_ms:.1f}ms")
        
        # 에러율 경고
        if metrics.error_rate > 5:  # 5%
            logger.warning(f"High error rate: {metrics.error_rate:.1f}%")
    
    def get_current_metrics(self) -> PerformanceMetrics:
        """현재 메트릭 반환"""
        with self._lock:
            return self.current_metrics
    
    def get_metrics_summary(self) -> Dict:
        """메트릭 요약 반환 (JSON 직렬화 가능)"""
        metrics = self.get_current_metrics()
        
        return {
            "timestamp": datetime.fromtimestamp(metrics.timestamp).isoformat(),
            "system": {
                "cpu_percent": round(metrics.cpu_percent, 2),
                "memory_used_mb": round(metrics.memory_used_mb, 2),
                "memory_percent": round(metrics.memory_percent, 2)
            },
            "requests": {
                "rps": round(metrics.requests_per_second, 2),
                "avg_response_ms": round(metrics.avg_response_time_ms, 2),
                "p95_response_ms": round(metrics.p95_response_time_ms, 2),
                "p99_response_ms": round(metrics.p99_response_time_ms, 2),
                "error_rate": round(metrics.error_rate, 2)
            },
            "ckks": {
                "rps": round(metrics.ckks_requests_per_second, 2),
                "avg_processing_ms": round(metrics.ckks_avg_processing_ms, 2),
                "cache_hit_rate": round(
                    (metrics.ckks_context_cache_hits / 
                     (metrics.ckks_context_cache_hits + metrics.ckks_context_cache_misses) * 100) 
                    if (metrics.ckks_context_cache_hits + metrics.ckks_context_cache_misses) > 0 else 0, 2
                )
            },
            "scalability": {
                "concurrent_capacity": "100 sensors",
                "max_rps_target": 1000,
                "current_load_percent": round(
                    (metrics.requests_per_second / 1000 * 100), 2
                ) if metrics.requests_per_second else 0
            }
        }
    
    def get_performance_report(self) -> str:
        """성능 리포트 문자열 생성"""
        summary = self.get_metrics_summary()
        
        report = f"""
🚀 ICS Server Performance Report (100-Sensor Scalability)
📅 Timestamp: {summary['timestamp']}

💻 System Resources:
   CPU Usage: {summary['system']['cpu_percent']}%
   Memory: {summary['system']['memory_used_mb']} MB ({summary['system']['memory_percent']}%)

📊 Request Processing:
   RPS: {summary['requests']['rps']} req/sec
   Avg Response: {summary['requests']['avg_response_ms']} ms
   P95 Response: {summary['requests']['p95_response_ms']} ms
   Error Rate: {summary['requests']['error_rate']}%

🔐 CKKS Performance:
   CKKS RPS: {summary['ckks']['rps']} req/sec
   Avg Processing: {summary['ckks']['avg_processing_ms']} ms
   Cache Hit Rate: {summary['ckks']['cache_hit_rate']}%

📈 Scalability Status:
   Current Load: {summary['scalability']['current_load_percent']}% of target
   Sensor Capacity: {summary['scalability']['concurrent_capacity']}
   Target RPS: {summary['scalability']['max_rps_target']}
"""
        return report

# 전역 성능 모니터 인스턴스
GLOBAL_PERFORMANCE_MONITOR = PerformanceMonitor()

def get_performance_monitor() -> PerformanceMonitor:
    """전역 성능 모니터 반환"""
    return GLOBAL_PERFORMANCE_MONITOR