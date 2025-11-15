# 실험 시나리오별 메모리 측정 가이드

## 개요
CKKS와 Bulletproof 알고리즘의 Local Library와 Network Based 실험별 메모리 사용량을 측정합니다.

## 실험 시나리오

### 시나리오 구성
- **알고리즘**: CKKS, Bulletproof
- **실험 유형**: Local Library, Network Based
- **센서 수**: 1개, 10개
- **주파수**: 1Hz, 2Hz, 10Hz

**총 24개 시나리오**:
1. CKKS Local: 1센서 1Hz, 1센서 2Hz, 1센서 10Hz, 10센서 1Hz, 10센서 2Hz, 10센서 10Hz
2. CKKS Network: 1센서 1Hz, 1센서 2Hz, 1센서 10Hz, 10센서 1Hz, 10센서 2Hz, 10센서 10Hz
3. Bulletproof Local: 1센서 1Hz, 1센서 2Hz, 1센서 10Hz, 10센서 1Hz, 10센서 2Hz, 10센서 10Hz
4. Bulletproof Network: 1센서 1Hz, 1센서 2Hz, 1센서 10Hz, 10센서 1Hz, 10센서 2Hz, 10센서 10Hz

## 사용 방법

### 1. 전체 실험 실행

```bash
cd /home/woohyunchoi/ics-server-verifier
source venv/bin/activate

# 전체 실험 (각 시나리오 30초)
python measure_experiment_memory.py

# 지속 시간 변경 (예: 60초)
python measure_experiment_memory.py --duration 60
```

### 2. 특정 알고리즘만 실행

```bash
# CKKS만
python measure_experiment_memory.py --algorithm ckks

# Bulletproof만
python measure_experiment_memory.py --algorithm bulletproof
```

### 3. 특정 실험 유형만 실행

```bash
# Local Library만
python measure_experiment_memory.py --type local

# Network Based만
python measure_experiment_memory.py --type network
```

### 4. Network Based 실험 주의사항

Network Based 실험은 **서버가 실행 중이어야** 합니다:

```bash
# 터미널 1: 서버 실행
python main.py --host 0.0.0.0 --port 8084

# 터미널 2: 실험 실행
python measure_experiment_memory.py --type network
```

## 측정 결과

### 결과 파일
- `experiment_memory_measurements.json`: 모든 측정 결과

### 측정 항목
각 시나리오별로:
- **baseline_mb**: 초기 메모리
- **peak_mb**: 최대 메모리 사용량
- **average_mb**: 평균 메모리 사용량
- **final_mb**: 최종 메모리 사용량
- **memory_increase_mb**: 메모리 증가량

## 결과 분석 예시

### JSON 결과 구조
```json
{
  "experiments": [
    {
      "scenario": "ckks_local_1sensor_1hz",
      "algorithm": "ckks",
      "experiment_type": "local",
      "sensor_count": 1,
      "frequency": 1,
      "baseline_mb": 24.22,
      "peak_mb": 365.42,
      "average_mb": 340.15,
      "final_mb": 365.42,
      "memory_increase_mb": 341.20,
      "measurements": [...],
      "timestamp": 1761909915.59
    },
    ...
  ],
  "summary": {
    "ckks_local_1sensor_1hz": {
      "peak_mb": 365.42,
      "average_mb": 340.15,
      "memory_increase_mb": 341.20
    },
    ...
  }
}
```

### 결과 분석 스크립트

```python
import json

with open('experiment_memory_measurements.json') as f:
    data = json.load(f)

# 알고리즘별 비교
for algorithm in ['ckks', 'bulletproof']:
    print(f"\n{algorithm.upper()} 결과:")
    for exp in data['experiments']:
        if exp['algorithm'] == algorithm:
            print(
                f"  {exp['experiment_type']}_{exp['sensor_count']}sensor_{exp['frequency']}hz: "
                f"최대 {exp['peak_mb']:.2f}MB, 증가 {exp['memory_increase_mb']:.2f}MB"
            )
```

## 예상 실행 시간

- 각 시나리오: 30초 (기본값)
- 총 24개 시나리오: 약 12-15분
- 실험 간 대기 시간 포함: 약 20분

## 주의사항

1. **Network Based 실험**: 서버가 실행 중이어야 함
2. **메모리 부족**: 시스템 메모리가 충분한지 확인
3. **실험 순서**: Local 실험 후 Network 실험 권장
4. **중단 가능**: Ctrl+C로 중단 가능

## 결과 활용

측정 결과를 사용하여:
- 알고리즘별 메모리 효율성 비교
- 센서 수에 따른 메모리 증가 추이 분석
- 주파수에 따른 메모리 사용 패턴 분석
- Local vs Network 메모리 오버헤드 비교

---
**작성일**: 2025년 1월  
**측정 도구**: Python psutil, TenSEAL, FastAPI  
**권장 환경**: 16GB+ RAM

