# ICS Bulletproof Verifier - 실시간 대시보드 가이드

## 개요

FastAPI 기반 실시간 모니터링 대시보드가 추가되었습니다. 메모리 기반으로 최근 50개의 검증 요청을 추적하고 통계를 제공합니다.

## 새로 추가된 엔드포인트

### 1. `/api/v1/metrics/summary` (GET)

메트릭 요약 정보를 JSON 형식으로 반환합니다.

**응답 예시:**
```json
{
  "summary": {
    "total_requests": 19,
    "count_by_mode": {
      "ZK_ONLY": 14,
      "RAW": 5
    },
    "count_by_result": {
      "ok": 10,
      "fail": 9
    },
    "challenge_mismatch": 0,
    "nonce_reuse": 1,
    "domain_mismatch": 0,
    "invalid_schema": 18,
    "internal_error": 0,
    "avg_latency_ms": 0.335,
    "min_latency_ms": 0.141,
    "max_latency_ms": 0.484
  },
  "last_events": [
    {
      "timestamp": 1763031121.894862,
      "mode": "ZK_ONLY",
      "result": "fail",
      "reason": "invalid_schema",
      "latency_ms": 0.141,
      "sensor_id": "INVALID_SENSOR"
    },
    ...
  ]
}
```

**필드 설명:**

- `total_requests`: 서버 시작 이후 총 요청 수
- `count_by_mode`: 모드별 카운트 (ZK_ONLY, RAW)
- `count_by_result`: 결과별 카운트 (ok, fail)
- `challenge_mismatch`: 챌린지 불일치 수
- `nonce_reuse`: Nonce 재사용 감지 수
- `domain_mismatch`: 도메인 불일치 수 (기록용, 처리는 계속)
- `invalid_schema`: 스키마 검증 실패 수
- `internal_error`: 내부 오류 수
- `avg_latency_ms`: 평균 처리 시간 (밀리초)
- `min_latency_ms`: 최소 처리 시간
- `max_latency_ms`: 최대 처리 시간
- `last_events`: 최근 50개 이벤트 (최신순)

### 2. `/dashboard` (GET)

실시간 웹 대시보드를 HTML로 제공합니다.

**기능:**
- 3초마다 자동 새로고침
- 통계 요약 카드
- 최근 이벤트 테이블
- 반응형 디자인

**접속 방법:**
```bash
# 브라우저에서 접속
http://localhost:8085/dashboard
```

## 대시보드 화면 구성

### 📊 Summary Statistics 카드

8개의 통계 박스로 구성:

1. **Total Requests**: 총 요청 수
2. **Success Rate**: 성공률 (%)
3. **ZK_ONLY Mode**: ZK_ONLY 모드 요청 수
4. **RAW Mode**: RAW 모드 요청 수
5. **Challenge Mismatch**: 챌린지 불일치 수
6. **Nonce Reuse**: Nonce 재사용 감지 수
7. **Invalid Schema**: 스키마 검증 실패 수
8. **Avg Latency**: 평균 처리 시간

### 📝 Recent Events 카드

최근 50개 이벤트를 테이블 형식으로 표시:

| 컬럼 | 설명 |
|------|------|
| Time | 요청 시간 |
| Mode | 검증 모드 (ZK_ONLY, RAW) |
| Result | 결과 (ok, fail) |
| Reason | 실패 사유 (challenge_mismatch, nonce_reuse 등) |
| Latency (ms) | 처리 시간 |
| Sensor ID | 센서 ID |

## 메트릭 수집 구조

### 메모리 기반 추적

```
/api/v1/verify/bulletproof (매 요청)
    ↓
메트릭 기록 (metrics_tracker.py)
    ↓
최근 50개 이벤트 메모리 저장 (deque)
    ↓
/api/v1/metrics/summary API
    ↓
통계 계산 및 반환
    ↓
/dashboard 웹 페이지
    ↓
3초마다 자동 새로고침
```

### 수집되는 정보

매 요청마다 다음 정보가 기록됩니다:

```python
{
    "timestamp": 1763031121.894862,  # UNIX timestamp
    "mode": "ZK_ONLY",                # 검증 모드
    "result": "ok" | "fail",          # 결과
    "reason": "...",                  # 실패 사유 (선택)
    "latency_ms": 0.525,              # 처리 시간
    "sensor_id": "SENSOR_001"         # 센서 ID
}
```

### 실패 사유 (reason) 종류

- `challenge_mismatch`: 클라이언트-서버 챌린지 불일치
- `nonce_reuse`: Nonce 재사용 감지
- `domain_mismatch`: 도메인 불일치 (처리는 계속)
- `invalid_schema`: Pydantic 스키마 검증 실패
- `internal_error`: 서버 내부 오류

## 구현 파일

### 1. `api/utils/metrics_tracker.py`

메트릭 추적 싱글톤 클래스

**주요 클래스:**
- `MetricsTracker`: 최근 50개 이벤트 메모리 관리
- `VerificationEvent`: 이벤트 데이터 모델

**주요 메서드:**
```python
def record_event(mode, result, latency_ms, reason=None, sensor_id=None)
def get_summary() -> Dict
def clear()
```

### 2. `api/metrics_endpoint.py`

메트릭 및 대시보드 엔드포인트

**라우트:**
- `GET /api/v1/metrics/summary`: JSON 메트릭 반환
- `GET /dashboard`: HTML 대시보드 페이지

### 3. `api/bulletproof_endpoint.py` (수정됨)

기존 검증 엔드포인트에 메트릭 기록 추가

**변경 사항:**
- 매 요청마다 `metrics.record_event()` 호출
- 성공/실패 여부와 사유 기록
- 처리 시간 기록

### 4. `server_integrated.py` (수정됨)

메트릭 라우터 등록

**변경 사항:**
```python
from api.metrics_endpoint import router as metrics_router
app.include_router(metrics_router)
```

## 사용 예시

### Python에서 메트릭 API 호출

```python
import requests

# 메트릭 조회
response = requests.get("http://localhost:8085/api/v1/metrics/summary")
data = response.json()

print(f"Total Requests: {data['summary']['total_requests']}")
print(f"Success Rate: {data['summary']['count_by_result'].get('ok', 0) / data['summary']['total_requests'] * 100:.1f}%")
print(f"Avg Latency: {data['summary']['avg_latency_ms']:.3f}ms")
```

### curl로 메트릭 확인

```bash
curl http://localhost:8085/api/v1/metrics/summary | jq '.summary'
```

**출력:**
```json
{
  "total_requests": 19,
  "count_by_mode": {
    "ZK_ONLY": 14,
    "RAW": 5
  },
  "avg_latency_ms": 0.335
}
```

### 대시보드 스크린샷 접속

1. 브라우저 열기
2. `http://localhost:8085/dashboard` 접속
3. 실시간 통계 확인
4. 3초마다 자동 새로고침

## 테스트

### 테스트 스크립트 실행

```bash
python3 test_dashboard.py
```

**테스트 내용:**
1. ✅ 10개 성공 요청 (ZK_ONLY)
2. ✅ 5개 RAW 모드 요청
3. ✅ Nonce 재사용 테스트
4. ✅ 도메인 불일치 테스트
5. ✅ 스키마 검증 실패 테스트
6. ✅ 메트릭 요약 확인

### 예상 출력

```
================================================================================
🧪 ICS Bulletproof Verifier Dashboard Test
================================================================================

1️⃣ Generating 10 successful ZK_ONLY requests...
   Request 1/10: True
   Request 2/10: True
   ...

📊 Checking metrics summary...

   Summary Statistics:
   - Total Requests: 19
   - ZK_ONLY Mode: 14
   - RAW Mode: 5
   - Nonce Reuse: 1
   - Avg Latency: 0.335ms

================================================================================
✅ Test completed! Open http://localhost:8085/dashboard in your browser
================================================================================
```

## 성능 특성

### 메모리 사용

- **최대 50개 이벤트** 메모리 보관
- `collections.deque(maxlen=50)` 사용
- 자동 오래된 항목 제거
- 메모리 효율적

### 처리 오버헤드

- 메트릭 기록: **~0.01ms**
- 기존 검증 성능에 영향 없음
- Thread-safe 구현 (Lock 사용)

### 자동 새로고침

- 대시보드: **3초마다** API 폴링
- 서버 부하 최소화
- 실시간 모니터링 가능

## 제한 사항

### 1. 메모리 기반

- 서버 재시작 시 메트릭 초기화
- 영구 저장 없음
- 최근 50개 이벤트만 보관

### 2. 단일 서버

- 다중 서버 환경에서는 각 서버별 메트릭
- 중앙 집중식 메트릭 없음

### 3. 인증 없음

- 대시보드 접근 제한 없음
- 프로덕션 환경에서는 인증 추가 권장

## 확장 가능성

### 영구 저장 추가

```python
# Redis 연동 예시
import redis

r = redis.Redis(host='localhost', port=6379, db=0)

def record_event(...):
    # 메모리에 기록
    self._events.append(event)
    # Redis에도 저장
    r.zadd('events', {json.dumps(event): event.timestamp})
```

### Prometheus 메트릭 노출

```python
from prometheus_client import Counter, Histogram

request_counter = Counter('bulletproof_requests_total', 'Total requests')
latency_histogram = Histogram('bulletproof_latency_seconds', 'Request latency')

@router.post("/api/v1/verify/bulletproof")
async def verify_bulletproof_new(request: Request):
    request_counter.inc()
    with latency_histogram.time():
        # 검증 수행
        ...
```

### Grafana 대시보드

- Prometheus + Grafana 연동
- 장기 메트릭 저장
- 고급 시각화 및 알람

## 트러블슈팅

### 메트릭이 표시되지 않음

**문제:** 대시보드에 "No events yet..." 표시

**해결:**
1. 서버가 실행 중인지 확인: `ps aux | grep server_integrated.py`
2. 요청이 들어왔는지 확인: `curl -X POST http://localhost:8085/api/v1/verify/bulletproof -d '{...}'`
3. 메트릭 API 확인: `curl http://localhost:8085/api/v1/metrics/summary`

### 대시보드가 로드되지 않음

**문제:** 브라우저에서 접속 실패

**해결:**
1. 서버 포트 확인: `netstat -tuln | grep 8085`
2. 로그 확인: `tail -f /tmp/server_dashboard.log`
3. 방화벽 확인: `sudo ufw status`

### 메트릭이 리셋됨

**문제:** 메트릭이 갑자기 0으로 리셋

**원인:** 서버 재시작 또는 메모리 기반 특성

**해결:** 영구 저장소 연동 (Redis, PostgreSQL 등)

## 보안 고려사항

### 1. 대시보드 접근 제어

프로덕션 환경에서는 인증 추가 권장:

```python
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials

security = HTTPBasic()

@router.get("/dashboard")
async def dashboard(credentials: HTTPBasicCredentials = Depends(security)):
    correct_username = "admin"
    correct_password = "secret"

    if credentials.username != correct_username or credentials.password != correct_password:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials"
        )

    # 대시보드 반환
    ...
```

### 2. 메트릭 API 보호

IP 화이트리스트 또는 API 키 인증:

```python
from fastapi import Header, HTTPException

async def verify_api_key(x_api_key: str = Header()):
    if x_api_key != "secret_key":
        raise HTTPException(status_code=403, detail="Invalid API key")
    return x_api_key

@router.get("/api/v1/metrics/summary", dependencies=[Depends(verify_api_key)])
async def get_metrics_summary():
    ...
```

### 3. CORS 설정

크로스 오리진 요청 제한:

```python
from fastapi.middleware.cors import CORSMiddleware

app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://yourdomain.com"],
    allow_methods=["GET"],
    allow_headers=["*"],
)
```

## 결론

실시간 대시보드를 통해 ICS Bulletproof Verifier의 운영 상태를 실시간으로 모니터링할 수 있습니다. 메모리 기반으로 경량화되어 성능 영향이 최소화되었으며, 필요 시 영구 저장소와 고급 모니터링 시스템으로 확장 가능합니다.

---

**버전**: 2.0.0 (Dashboard 추가)
**최종 업데이트**: 2025-11-13
**상태**: Production Ready ✅
