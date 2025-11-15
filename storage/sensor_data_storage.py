#!/usr/bin/env python3
"""
ICS Sensor Data JSON Storage System
==================================

센서 데이터와 검증 결과를 JSON 파일로 저장하는 시스템입니다.
실시간 데이터 수집, 분석, 모니터링을 위한 구조화된 저장소를 제공합니다.

특징:
- 센서별 개별 파일 저장
- 날짜별 자동 분할 
- 실시간 쓰기 최적화
- 검색 및 집계 지원
- 백업 및 아카이빙
"""

import json
import time
import os
from datetime import datetime, date
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple, Union
from dataclasses import dataclass, asdict
import asyncio
import threading
import queue
import uuid
import shutil
from loguru import logger

# 시각화 라이브러리
try:
    import matplotlib.pyplot as plt
    import seaborn as sns
    import pandas as pd
    import numpy as np
    VISUALIZATION_AVAILABLE = True
except ImportError:
    VISUALIZATION_AVAILABLE = False
    logger.warning("Visualization libraries not available. Install matplotlib, seaborn, pandas, numpy for charts.")

@dataclass
class SensorDataPoint:
    """센서 데이터 포인트"""
    sensor_id: str
    timestamp: float
    value: Optional[float]
    algorithm: str  # CKKS, HMAC, Ed25519, Bulletproof
    verification_result: bool
    processing_time_ms: float
    request_id: str
    session_id: Optional[str] = None
    
    # 알고리즘별 추가 데이터
    ckks_data: Optional[Dict[str, Any]] = None
    hmac_data: Optional[Dict[str, Any]] = None
    ed25519_data: Optional[Dict[str, Any]] = None
    bulletproof_data: Optional[Dict[str, Any]] = None
    
    # 메타데이터
    client_ip: Optional[str] = None
    user_agent: Optional[str] = None
    batch_id: Optional[str] = None
    
    def to_dict(self) -> Dict[str, Any]:
        """딕셔너리로 변환"""
        data = asdict(self)
        data['datetime'] = datetime.fromtimestamp(self.timestamp).isoformat()
        data['date'] = datetime.fromtimestamp(self.timestamp).date().isoformat()
        return data

class SensorDataStorage:
    """센서 데이터 JSON 저장 시스템"""
    
    def __init__(self, base_dir: str = "/home/woohyunchoi/ics-server-verifier/data"):
        self.base_dir = Path(base_dir)
        self.base_dir.mkdir(parents=True, exist_ok=True)
        
        # 저장 디렉토리 구조 (알고리즘별 분리)
        self.sensor_data_dir = self.base_dir / "sensor_data"
        self.daily_data_dir = self.base_dir / "daily_summaries"
        self.archive_dir = self.base_dir / "archive"
        self.visualizations_dir = self.base_dir / "visualizations"
        
        # 알고리즘별 디렉토리
        self.algorithms = ["CKKS", "HMAC", "Ed25519", "Bulletproof"]
        
        for dir_path in [self.sensor_data_dir, self.daily_data_dir, self.archive_dir, self.visualizations_dir]:
            dir_path.mkdir(parents=True, exist_ok=True)
            
        # 알고리즘별 센서 데이터 폴더 생성
        for algorithm in self.algorithms:
            algorithm_dir = self.sensor_data_dir / algorithm
            algorithm_dir.mkdir(exist_ok=True)
        
        # 비동기 쓰기를 위한 큐
        self.write_queue = queue.Queue()
        self.writer_thread = None
        self.running = True
        
        # 현재 열린 파일들 (성능 최적화)
        self._open_files = {}
        self._file_locks = {}
        
        # 통계
        self._stats = {
            'total_records': 0,
            'records_by_sensor': {},
            'records_by_algorithm': {},
            'last_write_time': None
        }
        
        self._start_writer_thread()
        logger.info(f"SensorDataStorage initialized at {self.base_dir}")
    
    def _start_writer_thread(self):
        """백그라운드 쓰기 스레드 시작"""
        self.writer_thread = threading.Thread(target=self._writer_worker, daemon=True)
        self.writer_thread.start()
    
    def _writer_worker(self):
        """백그라운드 쓰기 워커"""
        while self.running:
            try:
                # 큐에서 데이터 가져오기 (타임아웃으로 종료 감지)
                data_point = self.write_queue.get(timeout=1.0)
                self._write_data_point_sync(data_point)
                self.write_queue.task_done()
            except queue.Empty:
                continue
            except Exception as e:
                logger.error(f"Writer worker error: {e}")
    
    def _get_sensor_file_path(self, sensor_id: str, algorithm: str, date_obj: date) -> Path:
        """알고리즘별 센서 일일 파일 경로 생성"""
        algorithm_dir = self.sensor_data_dir / algorithm
        sensor_dir = algorithm_dir / sensor_id
        sensor_dir.mkdir(exist_ok=True)
        return sensor_dir / f"{date_obj.isoformat()}.jsonl"
    
    def _get_file_lock(self, file_path: Path) -> threading.Lock:
        """파일별 락 가져오기"""
        path_str = str(file_path)
        if path_str not in self._file_locks:
            self._file_locks[path_str] = threading.Lock()
        return self._file_locks[path_str]
    
    def _write_data_point_sync(self, data_point: SensorDataPoint):
        """동기 데이터 포인트 쓰기 (알고리즘별 분리)"""
        try:
            # 파일 경로 결정 (알고리즘별)
            data_date = datetime.fromtimestamp(data_point.timestamp).date()
            file_path = self._get_sensor_file_path(data_point.sensor_id, data_point.algorithm, data_date)
            
            # 파일별 락으로 동시 쓰기 방지
            file_lock = self._get_file_lock(file_path)
            
            with file_lock:
                # JSONL 형식으로 한 줄씩 저장 (빠른 쓰기, 쉬운 파싱)
                with open(file_path, 'a', encoding='utf-8') as f:
                    json.dump(data_point.to_dict(), f, ensure_ascii=False, separators=(',', ':'))
                    f.write('\n')
            
            # 통계 업데이트
            self._stats['total_records'] += 1
            self._stats['records_by_sensor'][data_point.sensor_id] = \
                self._stats['records_by_sensor'].get(data_point.sensor_id, 0) + 1
            self._stats['records_by_algorithm'][data_point.algorithm] = \
                self._stats['records_by_algorithm'].get(data_point.algorithm, 0) + 1
            self._stats['last_write_time'] = time.time()
            
        except Exception as e:
            logger.error(f"Failed to write data point: {e}")
    
    async def store_sensor_data(self, data_point: SensorDataPoint):
        """센서 데이터 비동기 저장"""
        try:
            # 큐에 추가 (백그라운드에서 처리)
            self.write_queue.put_nowait(data_point)
            logger.debug(f"Queued sensor data: {data_point.sensor_id} at {data_point.timestamp}")
        except queue.Full:
            logger.warning("Write queue is full, data may be lost")
        except Exception as e:
            logger.error(f"Failed to queue sensor data: {e}")
    
    def store_sensor_data_sync(self, data_point: SensorDataPoint):
        """센서 데이터 동기 저장 (즉시 쓰기)"""
        self._write_data_point_sync(data_point)
    
    def get_sensor_data(self, sensor_id: str, 
                       algorithm: Optional[str] = None,
                       start_date: Optional[date] = None,
                       end_date: Optional[date] = None,
                       limit: Optional[int] = None) -> List[Dict[str, Any]]:
        """센서 데이터 조회 (알고리즘별)"""
        try:
            if not start_date:
                start_date = date.today()
            if not end_date:
                end_date = start_date
            
            data_points = []
            current_date = start_date
            
            # 검색할 알고리즘 결정
            search_algorithms = [algorithm] if algorithm else self.algorithms
            
            while current_date <= end_date:
                for alg in search_algorithms:
                    file_path = self._get_sensor_file_path(sensor_id, alg, current_date)
                    
                    if file_path.exists():
                        with open(file_path, 'r', encoding='utf-8') as f:
                            for line in f:
                                if limit and len(data_points) >= limit:
                                    break
                                try:
                                    data_point = json.loads(line.strip())
                                    data_points.append(data_point)
                                except json.JSONDecodeError:
                                    continue
                    
                    if limit and len(data_points) >= limit:
                        break
                
                current_date = date.fromordinal(current_date.toordinal() + 1)
                if limit and len(data_points) >= limit:
                    break
            
            # 시간순 정렬
            data_points.sort(key=lambda x: x['timestamp'])
            return data_points[-limit:] if limit else data_points
            
        except Exception as e:
            logger.error(f"Failed to get sensor data for {sensor_id}: {e}")
            return []
    
    def get_recent_data(self, sensor_id: Optional[str] = None, 
                       algorithm: Optional[str] = None,
                       minutes: int = 60,
                       limit: Optional[int] = 1000) -> List[Dict[str, Any]]:
        """최근 데이터 조회 (알고리즘별)"""
        try:
            cutoff_time = time.time() - (minutes * 60)
            recent_data = []
            
            # 검색할 알고리즘 결정
            search_algorithms = [algorithm] if algorithm else self.algorithms
            
            for alg in search_algorithms:
                algorithm_dir = self.sensor_data_dir / alg
                
                if sensor_id:
                    # 특정 센서
                    sensor_dirs = [algorithm_dir / sensor_id] if (algorithm_dir / sensor_id).exists() else []
                else:
                    # 모든 센서
                    sensor_dirs = [d for d in algorithm_dir.iterdir() if d.is_dir()]
                
                for sensor_dir in sensor_dirs:
                    # 최근 몇 일의 파일만 확인
                    for days_back in range(3):  # 최근 3일
                        check_date = date.fromordinal(date.today().toordinal() - days_back)
                        file_path = sensor_dir / f"{check_date.isoformat()}.jsonl"
                        
                        if file_path.exists():
                            with open(file_path, 'r', encoding='utf-8') as f:
                                for line in f:
                                    try:
                                        data_point = json.loads(line.strip())
                                        if data_point['timestamp'] >= cutoff_time:
                                            recent_data.append(data_point)
                                    except json.JSONDecodeError:
                                        continue
            
            # 시간순 정렬
            recent_data.sort(key=lambda x: x['timestamp'], reverse=True)
            
            return recent_data[:limit] if limit else recent_data
            
        except Exception as e:
            logger.error(f"Failed to get recent data: {e}")
            return []
    
    def get_sensor_statistics(self, sensor_id: Optional[str] = None,
                             start_date: Optional[date] = None,
                             end_date: Optional[date] = None) -> Dict[str, Any]:
        """센서 통계 조회"""
        try:
            if sensor_id:
                data_points = self.get_sensor_data(sensor_id, start_date, end_date)
                sensor_ids = [sensor_id]
            else:
                data_points = []
                sensor_dirs = [d for d in self.sensor_data_dir.iterdir() if d.is_dir()]
                sensor_ids = [d.name for d in sensor_dirs]
                
                for sensor_dir in sensor_dirs:
                    sensor_data = self.get_sensor_data(sensor_dir.name, start_date, end_date)
                    data_points.extend(sensor_data)
            
            if not data_points:
                return {"error": "No data found"}
            
            # 통계 계산
            total_records = len(data_points)
            successful_verifications = sum(1 for dp in data_points if dp['verification_result'])
            
            processing_times = [dp['processing_time_ms'] for dp in data_points]
            avg_processing_time = sum(processing_times) / len(processing_times)
            
            algorithms = {}
            for dp in data_points:
                alg = dp['algorithm']
                algorithms[alg] = algorithms.get(alg, 0) + 1
            
            return {
                "sensor_ids": sensor_ids,
                "total_records": total_records,
                "success_rate": successful_verifications / total_records * 100,
                "average_processing_time_ms": round(avg_processing_time, 3),
                "min_processing_time_ms": min(processing_times),
                "max_processing_time_ms": max(processing_times),
                "algorithms": algorithms,
                "date_range": {
                    "start": min(dp['datetime'] for dp in data_points),
                    "end": max(dp['datetime'] for dp in data_points)
                },
                "timestamp": time.time()
            }
            
        except Exception as e:
            logger.error(f"Failed to get statistics: {e}")
            return {"error": str(e)}
    
    def create_daily_summary(self, target_date: Optional[date] = None) -> Dict[str, Any]:
        """일일 요약 생성"""
        try:
            if not target_date:
                target_date = date.today()
            
            summary = {
                "date": target_date.isoformat(),
                "sensors": {},
                "algorithms": {},
                "total_records": 0,
                "total_success": 0,
                "performance": {
                    "avg_processing_time_ms": 0,
                    "min_processing_time_ms": float('inf'),
                    "max_processing_time_ms": 0
                },
                "created_at": datetime.now().isoformat()
            }
            
            processing_times = []
            
            # 모든 센서 데이터 처리
            for sensor_dir in self.sensor_data_dir.iterdir():
                if not sensor_dir.is_dir():
                    continue
                
                sensor_id = sensor_dir.name
                file_path = sensor_dir / f"{target_date.isoformat()}.jsonl"
                
                if not file_path.exists():
                    continue
                
                sensor_summary = {
                    "total_records": 0,
                    "successful_verifications": 0,
                    "algorithms": {},
                    "avg_processing_time_ms": 0
                }
                
                sensor_processing_times = []
                
                with open(file_path, 'r', encoding='utf-8') as f:
                    for line in f:
                        try:
                            data_point = json.loads(line.strip())
                            
                            # 센서별 통계
                            sensor_summary["total_records"] += 1
                            if data_point["verification_result"]:
                                sensor_summary["successful_verifications"] += 1
                            
                            alg = data_point["algorithm"]
                            sensor_summary["algorithms"][alg] = sensor_summary["algorithms"].get(alg, 0) + 1
                            
                            proc_time = data_point["processing_time_ms"]
                            sensor_processing_times.append(proc_time)
                            processing_times.append(proc_time)
                            
                            # 전체 통계
                            summary["total_records"] += 1
                            if data_point["verification_result"]:
                                summary["total_success"] += 1
                            
                            summary["algorithms"][alg] = summary["algorithms"].get(alg, 0) + 1
                            
                        except json.JSONDecodeError:
                            continue
                
                if sensor_processing_times:
                    sensor_summary["avg_processing_time_ms"] = sum(sensor_processing_times) / len(sensor_processing_times)
                
                summary["sensors"][sensor_id] = sensor_summary
            
            # 전체 성능 통계
            if processing_times:
                summary["performance"]["avg_processing_time_ms"] = sum(processing_times) / len(processing_times)
                summary["performance"]["min_processing_time_ms"] = min(processing_times)
                summary["performance"]["max_processing_time_ms"] = max(processing_times)
            
            summary["success_rate"] = (summary["total_success"] / summary["total_records"] * 100) if summary["total_records"] > 0 else 0
            
            # 요약 파일 저장
            summary_file = self.daily_data_dir / f"{target_date.isoformat()}.json"
            with open(summary_file, 'w', encoding='utf-8') as f:
                json.dump(summary, f, ensure_ascii=False, indent=2)
            
            logger.info(f"Created daily summary for {target_date}: {summary['total_records']} records")
            return summary
            
        except Exception as e:
            logger.error(f"Failed to create daily summary: {e}")
            return {"error": str(e)}
    
    def archive_old_data(self, days_to_keep: int = 30) -> Dict[str, Any]:
        """오래된 데이터 아카이빙"""
        try:
            cutoff_date = date.fromordinal(date.today().toordinal() - days_to_keep)
            archived_files = []
            
            for sensor_dir in self.sensor_data_dir.iterdir():
                if not sensor_dir.is_dir():
                    continue
                
                sensor_id = sensor_dir.name
                archive_sensor_dir = self.archive_dir / sensor_id
                archive_sensor_dir.mkdir(exist_ok=True)
                
                for file_path in sensor_dir.glob("*.jsonl"):
                    try:
                        file_date = date.fromisoformat(file_path.stem)
                        if file_date < cutoff_date:
                            # 아카이브로 이동
                            archive_path = archive_sensor_dir / file_path.name
                            shutil.move(str(file_path), str(archive_path))
                            archived_files.append(str(file_path))
                    except ValueError:
                        # 날짜 형식이 맞지 않는 파일 무시
                        continue
            
            logger.info(f"Archived {len(archived_files)} old data files")
            return {
                "archived_files": len(archived_files),
                "cutoff_date": cutoff_date.isoformat(),
                "files": archived_files
            }
            
        except Exception as e:
            logger.error(f"Failed to archive old data: {e}")
            return {"error": str(e)}
    
    def get_storage_info(self) -> Dict[str, Any]:
        """저장소 정보 조회"""
        try:
            total_files = 0
            total_size_bytes = 0
            
            # 센서 데이터 파일들
            for sensor_dir in self.sensor_data_dir.iterdir():
                if sensor_dir.is_dir():
                    for file_path in sensor_dir.glob("*.jsonl"):
                        total_files += 1
                        total_size_bytes += file_path.stat().st_size
            
            return {
                "base_directory": str(self.base_dir),
                "total_files": total_files,
                "total_size_bytes": total_size_bytes,
                "total_size_mb": round(total_size_bytes / (1024 * 1024), 2),
                "sensors": len([d for d in self.sensor_data_dir.iterdir() if d.is_dir()]),
                "statistics": self._stats,
                "queue_size": self.write_queue.qsize(),
                "writer_thread_active": self.writer_thread.is_alive() if self.writer_thread else False
            }
            
        except Exception as e:
            logger.error(f"Failed to get storage info: {e}")
            return {"error": str(e)}
    
    def shutdown(self):
        """저장소 정리"""
        logger.info("Shutting down sensor data storage...")
        self.running = False
        
        # 큐의 남은 데이터 처리
        while not self.write_queue.empty():
            try:
                data_point = self.write_queue.get_nowait()
                self._write_data_point_sync(data_point)
            except queue.Empty:
                break
        
        # 쓰기 스레드 종료 대기
        if self.writer_thread and self.writer_thread.is_alive():
            self.writer_thread.join(timeout=5.0)
        
        # 열린 파일들 정리
        self._open_files.clear()
        
        logger.success("Sensor data storage shutdown complete")

    # =============================================================================
    # 시각화 기능들
    # =============================================================================
    
    def create_performance_visualization(self, sensor_id: Optional[str] = None,
                                       algorithm: Optional[str] = None,
                                       hours: int = 24) -> Optional[str]:
        """성능 시각화 차트 생성"""
        if not VISUALIZATION_AVAILABLE:
            logger.warning("Visualization libraries not available")
            return None
            
        try:
            # 최근 데이터 가져오기
            data = self.get_recent_data(sensor_id=sensor_id, algorithm=algorithm, 
                                      minutes=hours*60, limit=10000)
            
            if not data:
                logger.warning("No data available for visualization")
                return None
            
            # DataFrame 생성
            df = pd.DataFrame(data)
            df['datetime'] = pd.to_datetime(df['timestamp'], unit='s')
            
            # 차트 생성
            plt.style.use('seaborn-v0_8')
            fig, axes = plt.subplots(2, 2, figsize=(15, 10))
            fig.suptitle(f'ICS Sensor Performance Analysis - {sensor_id or "All Sensors"}', fontsize=16)
            
            # 1. 처리 시간 분포
            axes[0, 0].hist(df['processing_time_ms'], bins=30, alpha=0.7, color='skyblue')
            axes[0, 0].set_title('Processing Time Distribution')
            axes[0, 0].set_xlabel('Processing Time (ms)')
            axes[0, 0].set_ylabel('Frequency')
            
            # 2. 알고리즘별 성공률
            if algorithm is None:
                success_by_alg = df.groupby('algorithm')['verification_result'].mean()
                axes[0, 1].bar(success_by_alg.index, success_by_alg.values, alpha=0.7)
                axes[0, 1].set_title('Success Rate by Algorithm')
                axes[0, 1].set_ylabel('Success Rate')
                axes[0, 1].tick_params(axis='x', rotation=45)
            else:
                # 시간별 성공률
                df_hourly = df.set_index('datetime').resample('H')['verification_result'].mean()
                axes[0, 1].plot(df_hourly.index, df_hourly.values, marker='o')
                axes[0, 1].set_title('Success Rate Over Time')
                axes[0, 1].set_ylabel('Success Rate')
            
            # 3. 센서 값 시계열 (값이 있는 경우)
            if 'value' in df.columns and df['value'].notna().any():
                df_with_values = df[df['value'].notna()]
                if not df_with_values.empty:
                    axes[1, 0].scatter(df_with_values['datetime'], df_with_values['value'], 
                                     alpha=0.6, c=df_with_values['processing_time_ms'], 
                                     cmap='viridis')
                    axes[1, 0].set_title('Sensor Values Over Time')
                    axes[1, 0].set_xlabel('Time')
                    axes[1, 0].set_ylabel('Sensor Value')
                else:
                    axes[1, 0].text(0.5, 0.5, 'No sensor values available', 
                                  ha='center', va='center', transform=axes[1, 0].transAxes)
            else:
                axes[1, 0].text(0.5, 0.5, 'No sensor values available', 
                              ha='center', va='center', transform=axes[1, 0].transAxes)
            
            # 4. 처리량 시계열
            df_throughput = df.set_index('datetime').resample('10T').size()  # 10분 간격
            axes[1, 1].plot(df_throughput.index, df_throughput.values, marker='o', linewidth=2)
            axes[1, 1].set_title('Throughput (requests per 10 minutes)')
            axes[1, 1].set_xlabel('Time')
            axes[1, 1].set_ylabel('Request Count')
            
            plt.tight_layout()
            
            # 파일 저장
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f"performance_{algorithm or 'all'}_{sensor_id or 'all'}_{timestamp}.png"
            filepath = self.visualizations_dir / filename
            
            plt.savefig(filepath, dpi=300, bbox_inches='tight')
            plt.close()
            
            logger.info(f"Performance visualization saved: {filepath}")
            return str(filepath)
            
        except Exception as e:
            logger.error(f"Failed to create performance visualization: {e}")
            return None
    
    def create_algorithm_comparison_chart(self, sensor_id: Optional[str] = None,
                                        hours: int = 24) -> Optional[str]:
        """알고리즘 비교 차트 생성"""
        if not VISUALIZATION_AVAILABLE:
            logger.warning("Visualization libraries not available")
            return None
            
        try:
            # 모든 알고리즘 데이터 가져오기
            all_data = []
            for algorithm in self.algorithms:
                data = self.get_recent_data(sensor_id=sensor_id, algorithm=algorithm,
                                          minutes=hours*60, limit=5000)
                all_data.extend(data)
            
            if not all_data:
                logger.warning("No data available for algorithm comparison")
                return None
            
            df = pd.DataFrame(all_data)
            
            # 차트 생성
            fig, axes = plt.subplots(2, 2, figsize=(15, 10))
            fig.suptitle(f'Algorithm Performance Comparison - {sensor_id or "All Sensors"}', fontsize=16)
            
            # 1. 처리시간 박스플롯
            df_clean = df[df['processing_time_ms'] < df['processing_time_ms'].quantile(0.95)]  # 이상치 제거
            df_clean.boxplot(column='processing_time_ms', by='algorithm', ax=axes[0, 0])
            axes[0, 0].set_title('Processing Time by Algorithm')
            axes[0, 0].set_xlabel('Algorithm')
            axes[0, 0].set_ylabel('Processing Time (ms)')
            
            # 2. 성공률 비교
            success_rates = df.groupby('algorithm')['verification_result'].agg(['mean', 'count'])
            bars = axes[0, 1].bar(success_rates.index, success_rates['mean'], alpha=0.7)
            axes[0, 1].set_title('Success Rate Comparison')
            axes[0, 1].set_ylabel('Success Rate')
            axes[0, 1].set_ylim(0, 1)
            
            # 바 위에 개수 표시
            for bar, count in zip(bars, success_rates['count']):
                height = bar.get_height()
                axes[0, 1].text(bar.get_x() + bar.get_width()/2., height + 0.01,
                               f'n={count}', ha='center', va='bottom')
            
            # 3. 처리량 비교 (시간별)
            df['datetime'] = pd.to_datetime(df['timestamp'], unit='s')
            throughput_by_alg = df.groupby(['algorithm', pd.Grouper(key='datetime', freq='H')]).size().unstack(level=0, fill_value=0)
            
            if not throughput_by_alg.empty:
                throughput_by_alg.plot(ax=axes[1, 0], marker='o', linewidth=2)
                axes[1, 0].set_title('Hourly Throughput by Algorithm')
                axes[1, 0].set_xlabel('Time')
                axes[1, 0].set_ylabel('Requests per Hour')
                axes[1, 0].legend(title='Algorithm')
            
            # 4. 평균 성능 요약
            perf_summary = df.groupby('algorithm').agg({
                'processing_time_ms': ['mean', 'std'],
                'verification_result': 'mean'
            }).round(3)
            
            # 테이블로 표시
            axes[1, 1].axis('tight')
            axes[1, 1].axis('off')
            
            table_data = []
            for alg in perf_summary.index:
                row = [
                    alg,
                    f"{perf_summary.loc[alg, ('processing_time_ms', 'mean')]:.1f}ms",
                    f"±{perf_summary.loc[alg, ('processing_time_ms', 'std')]:.1f}ms",
                    f"{perf_summary.loc[alg, ('verification_result', 'mean')]:.3f}"
                ]
                table_data.append(row)
            
            table = axes[1, 1].table(cellText=table_data,
                                   colLabels=['Algorithm', 'Avg Time', 'Std Dev', 'Success Rate'],
                                   cellLoc='center',
                                   loc='center')
            table.auto_set_font_size(False)
            table.set_fontsize(10)
            table.scale(1.2, 1.5)
            axes[1, 1].set_title('Performance Summary')
            
            plt.tight_layout()
            
            # 파일 저장
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f"algorithm_comparison_{sensor_id or 'all'}_{timestamp}.png"
            filepath = self.visualizations_dir / filename
            
            plt.savefig(filepath, dpi=300, bbox_inches='tight')
            plt.close()
            
            logger.info(f"Algorithm comparison chart saved: {filepath}")
            return str(filepath)
            
        except Exception as e:
            logger.error(f"Failed to create algorithm comparison chart: {e}")
            return None
    
    def create_sensor_dashboard(self, hours: int = 24) -> Optional[str]:
        """센서 대시보드 생성"""
        if not VISUALIZATION_AVAILABLE:
            logger.warning("Visualization libraries not available")
            return None
            
        try:
            # 모든 센서의 최근 데이터
            all_data = self.get_recent_data(minutes=hours*60, limit=20000)
            
            if not all_data:
                logger.warning("No data available for dashboard")
                return None
            
            df = pd.DataFrame(all_data)
            df['datetime'] = pd.to_datetime(df['timestamp'], unit='s')
            
            # 대시보드 레이아웃
            fig = plt.figure(figsize=(20, 12))
            gs = fig.add_gridspec(3, 3, hspace=0.3, wspace=0.3)
            
            fig.suptitle('ICS Sensor Monitoring Dashboard', fontsize=20, fontweight='bold')
            
            # 1. 전체 시스템 상태 (왼쪽 상단)
            ax1 = fig.add_subplot(gs[0, 0])
            total_requests = len(df)
            success_rate = df['verification_result'].mean()
            avg_processing = df['processing_time_ms'].mean()
            
            status_text = f"""Total Requests: {total_requests:,}
Success Rate: {success_rate:.1%}
Avg Processing: {avg_processing:.1f}ms
Active Sensors: {df['sensor_id'].nunique()}
Timespan: {hours}h"""
            
            ax1.text(0.1, 0.5, status_text, transform=ax1.transAxes, 
                    fontsize=14, verticalalignment='center',
                    bbox=dict(boxstyle="round,pad=0.3", facecolor="lightblue"))
            ax1.set_title('System Status', fontsize=16, fontweight='bold')
            ax1.axis('off')
            
            # 2. 센서별 요청 수 (상단 중앙)
            ax2 = fig.add_subplot(gs[0, 1])
            sensor_counts = df['sensor_id'].value_counts().head(10)
            bars = ax2.bar(range(len(sensor_counts)), sensor_counts.values, color='lightgreen')
            ax2.set_title('Top 10 Active Sensors')
            ax2.set_xticks(range(len(sensor_counts)))
            ax2.set_xticklabels(sensor_counts.index, rotation=45, ha='right')
            ax2.set_ylabel('Request Count')
            
            # 3. 알고리즘별 분포 (상단 우측)
            ax3 = fig.add_subplot(gs[0, 2])
            alg_counts = df['algorithm'].value_counts()
            colors = ['#FF6B6B', '#4ECDC4', '#45B7D1', '#96CEB4']
            wedges, texts, autotexts = ax3.pie(alg_counts.values, labels=alg_counts.index, 
                                              autopct='%1.1f%%', colors=colors[:len(alg_counts)])
            ax3.set_title('Algorithm Distribution')
            
            # 4. 시간별 처리량 (중앙 전체)
            ax4 = fig.add_subplot(gs[1, :])
            hourly_data = df.set_index('datetime').resample('10T').size()
            ax4.plot(hourly_data.index, hourly_data.values, linewidth=3, color='darkblue', marker='o')
            ax4.fill_between(hourly_data.index, hourly_data.values, alpha=0.3, color='lightblue')
            ax4.set_title('Request Volume Over Time (10-minute intervals)', fontsize=14)
            ax4.set_xlabel('Time')
            ax4.set_ylabel('Requests per 10 minutes')
            ax4.grid(True, alpha=0.3)
            
            # 5. 처리시간 히트맵 (하단 좌측)
            ax5 = fig.add_subplot(gs[2, 0])
            df['hour'] = df['datetime'].dt.hour
            heatmap_data = df.groupby(['algorithm', 'hour'])['processing_time_ms'].mean().unstack(fill_value=0)
            
            if not heatmap_data.empty:
                sns.heatmap(heatmap_data, ax=ax5, cmap='YlOrRd', annot=True, fmt='.1f', cbar_kws={'label': 'Avg Time (ms)'})
                ax5.set_title('Processing Time Heatmap\n(Algorithm vs Hour)')
                ax5.set_xlabel('Hour of Day')
                ax5.set_ylabel('Algorithm')
            
            # 6. 성공률 추세 (하단 중앙)
            ax6 = fig.add_subplot(gs[2, 1])
            success_trend = df.set_index('datetime').resample('30T')['verification_result'].mean()
            ax6.plot(success_trend.index, success_trend.values, linewidth=2, color='green', marker='s')
            ax6.set_title('Success Rate Trend')
            ax6.set_xlabel('Time')
            ax6.set_ylabel('Success Rate')
            ax6.set_ylim(0, 1)
            ax6.grid(True, alpha=0.3)
            
            # 7. 응답시간 분포 (하단 우측)
            ax7 = fig.add_subplot(gs[2, 2])
            # 이상치 제거한 데이터로 히스토그램
            clean_times = df['processing_time_ms'][df['processing_time_ms'] < df['processing_time_ms'].quantile(0.95)]
            ax7.hist(clean_times, bins=30, alpha=0.7, color='orange', edgecolor='black')
            ax7.axvline(clean_times.mean(), color='red', linestyle='--', linewidth=2, label=f'Mean: {clean_times.mean():.1f}ms')
            ax7.set_title('Response Time Distribution')
            ax7.set_xlabel('Processing Time (ms)')
            ax7.set_ylabel('Frequency')
            ax7.legend()
            
            # 파일 저장
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f"sensor_dashboard_{timestamp}.png"
            filepath = self.visualizations_dir / filename
            
            plt.savefig(filepath, dpi=300, bbox_inches='tight')
            plt.close()
            
            logger.info(f"Sensor dashboard saved: {filepath}")
            return str(filepath)
            
        except Exception as e:
            logger.error(f"Failed to create sensor dashboard: {e}")
            return None

# 글로벌 인스턴스
_sensor_storage = None

def get_sensor_storage() -> SensorDataStorage:
    """글로벌 센서 스토리지 인스턴스 가져오기"""
    global _sensor_storage
    if _sensor_storage is None:
        _sensor_storage = SensorDataStorage()
    return _sensor_storage

def create_sensor_data_point(sensor_id: str, timestamp: float, value: Optional[float],
                            algorithm: str, verification_result: bool,
                            processing_time_ms: float, request_id: str,
                            **kwargs) -> SensorDataPoint:
    """센서 데이터 포인트 생성 헬퍼"""
    return SensorDataPoint(
        sensor_id=sensor_id,
        timestamp=timestamp,
        value=value,
        algorithm=algorithm,
        verification_result=verification_result,
        processing_time_ms=processing_time_ms,
        request_id=request_id,
        **kwargs
    )

if __name__ == "__main__":
    # 테스트 코드
    import random
    
    storage = SensorDataStorage("/tmp/test_sensor_storage")
    
    # 테스트 데이터 생성
    sensors = ["DM-PIT01", "DM-FIT01", "DM-TIT01"]
    algorithms = ["CKKS", "HMAC", "Ed25519", "Bulletproof"]
    
    for i in range(100):
        data_point = SensorDataPoint(
            sensor_id=random.choice(sensors),
            timestamp=time.time() - random.randint(0, 3600),
            value=random.uniform(0, 100),
            algorithm=random.choice(algorithms),
            verification_result=random.random() > 0.1,  # 90% 성공률
            processing_time_ms=random.uniform(1, 50),
            request_id=str(uuid.uuid4())[:8]
        )
        
        storage.store_sensor_data_sync(data_point)
    
    # 통계 출력
    stats = storage.get_sensor_statistics()
    print(json.dumps(stats, indent=2))
    
    storage.shutdown()