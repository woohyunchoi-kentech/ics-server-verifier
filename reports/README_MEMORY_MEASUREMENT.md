# CKKS 메모리 사용량 실측 가이드

## 개요
CKKS 동형암호의 실제 메모리 사용량을 측정하는 방법을 안내합니다.

## 측정 방법

### 1. 기본 메모리 측정 (스크립트 실행)

가상환경 활성화 후 스크립트 실행:

```bash
cd /home/woohyunchoi/ics-server-verifier
source venv/bin/activate
python measure_ckks_memory.py
```

이 스크립트는 다음을 측정합니다:
- TenSEAL 라이브러리 import 시 메모리
- CKKS 컨텍스트 생성 시 메모리
- 공개키 추출 시 메모리
- 암호화/복호화 작업 시 메모리
- 여러 값 동시 처리 시 메모리
- 100회 반복 작업 시 메모리

**결과 저장**: `ckks_memory_measurement.json`

### 2. 서버 실행 중 메모리 측정

서버를 실행하고 메모리 사용량을 모니터링:

```bash
# 방법 1: 별도 스크립트로 측정
python measure_server_memory.py

# 방법 2: 직접 서버 실행 후 모니터링
python main.py --host 0.0.0.0 --port 8084 &
SERVER_PID=$!
ps aux | grep $SERVER_PID
```

### 3. 수동 메모리 측정

#### 3.1 프로세스별 메모리 확인

```bash
# Python 프로세스 메모리 확인
ps aux | grep python | grep main.py

# 상세 메모리 정보
cat /proc/$(pgrep -f "main.py")/status | grep VmRSS
```

#### 3.2 실시간 메모리 모니터링

```bash
# watch 명령어로 실시간 모니터링
watch -n 1 'ps aux | grep "main.py" | grep -v grep'

# 또는 top 사용
top -p $(pgrep -f "main.py")
```

#### 3.3 시스템 전체 메모리

```bash
# 시스템 메모리 사용량
free -h

# 상세 정보
cat /proc/meminfo
```

### 4. 요청 처리 중 메모리 측정

서버가 실행 중일 때 실제 요청을 보내며 메모리 측정:

```bash
# 서버 실행
python main.py --host 0.0.0.0 --port 8084 &

# 메모리 측정 시작 (다른 터미널)
watch -n 0.5 'ps aux | grep "main.py" | grep -v grep | awk "{print \$6/1024 \"MB\"}"'

# CKKS 요청 전송 (다른 터미널)
curl -X POST "http://localhost:8084/api/v1/verify/ckks/by-id" \
  -H "Content-Type: application/json" \
  -d '{
    "encrypted_data": "...",
    "context_id": "ics_sensor"
  }'
```

## 측정 결과 해석

### 측정 결과 파일

1. **ckks_memory_measurement.json**: 기본 측정 결과
   - 각 단계별 메모리 사용량
   - 컨텍스트 크기
   - 암호화 데이터 크기

2. **server_memory_measurement.json**: 서버 실행 중 측정 결과
   - 시간별 메모리 변화
   - 최대/평균 메모리 사용량

### 주요 메트릭

- **RSS (Resident Set Size)**: 실제 물리 메모리 사용량
- **VMS (Virtual Memory Size)**: 가상 메모리 사용량
- **메모리 증가량**: 기준선 대비 증가량

## 실제 측정 예시

### 기본 측정 실행

```bash
$ python measure_ckks_memory.py

00:00:00 | INFO     | ======================================================================
00:00:00 | INFO     | CKKS 메모리 사용량 실측 시작
00:00:00 | INFO     | ======================================================================
00:00:00 | INFO     | [00_baseline] 프로세스: 45.23MB (증가: 0.00MB) | 시스템: 2.34GB/16.00GB (14.6%)
00:00:01 | INFO     | [01_after_import_tenseal] 프로세스: 125.45MB (증가: 80.22MB) | ...
00:00:02 | INFO     | [02_after_create_context] 프로세스: 131.58MB (증가: 86.35MB) | ...
00:00:02 | INFO     |   └─ 컨텍스트 직렬화 크기: 6.13MB (6,130,614 bytes)
...
```

### 서버 실행 중 측정

```bash
$ python measure_server_memory.py

00:00:00 | INFO     | ======================================================================
00:00:00 | INFO     | 서버 실행 및 메모리 모니터링
00:00:00 | INFO     | ======================================================================
00:00:00 | INFO     | 서버 PID: 12345
00:00:05 | INFO     | 초기 메모리: 145.67MB
00:00:07 | INFO     | [2.0s] 프로세스: 152.34MB (2.3%) | 시스템: 2.45GB/16.00GB (15.3%)
...
```

## 메모리 분석 팁

### 1. 메모리 누수 확인

```bash
# 시간 경과에 따른 메모리 증가 추이 확인
python -c "
import json
data = json.load(open('server_memory_measurement.json'))
for m in data['measurements']:
    print(f\"{m['elapsed_seconds']:.1f}s: {m['process']['rss_mb']:.2f}MB\")
"
```

### 2. 피크 메모리 확인

측정 결과에서 최대 메모리 사용량을 확인:
- 컨텍스트 생성 직후
- 많은 요청 처리 시
- 동시 요청 처리 시

### 3. 가비지 컬렉션 효과 확인

메모리 정리 전후 비교:
```python
import gc
gc.collect()  # 메모리 정리 전
# 측정
gc.collect()  # 메모리 정리 후
# 측정
```

## 문제 해결

### 메모리 측정 실패 시

1. **psutil 설치 확인**:
```bash
pip install psutil
```

2. **권한 문제**:
```bash
# 다른 프로세스의 메모리를 확인하려면 권한 필요
sudo python measure_ckks_memory.py
```

3. **서버가 시작되지 않는 경우**:
```bash
# 포트 확인
netstat -tulpn | grep 8084

# 로그 확인
tail -f logs/server.log
```

## 추가 분석 스크립트

### 메모리 사용량 그래프 생성

```python
import json
import matplotlib.pyplot as plt

# 측정 결과 로드
with open('ckks_memory_measurement.json') as f:
    data = json.load(f)

# 그래프 생성
measurements = data['summary']['measurements']
labels = [m['label'] for m in measurements]
memory = [m['process_memory_mb'] for m in measurements]

plt.figure(figsize=(12, 6))
plt.plot(range(len(labels)), memory, marker='o')
plt.xticks(range(len(labels)), labels, rotation=45, ha='right')
plt.ylabel('Memory (MB)')
plt.title('CKKS Memory Usage')
plt.grid(True)
plt.tight_layout()
plt.savefig('ckks_memory_usage.png')
```

## 참고 사항

- 측정 환경에 따라 결과가 달라질 수 있습니다
- 다른 프로세스의 메모리 사용량도 고려해야 합니다
- 가비지 컬렉션 시점에 따라 메모리 사용량이 변동됩니다
- 실제 운영 환경에서 측정하는 것이 가장 정확합니다

---

**작성일**: 2025년 1월  
**측정 도구**: Python psutil, TenSEAL  
**권장 방법**: 기본 측정 + 서버 실행 중 측정 병행

