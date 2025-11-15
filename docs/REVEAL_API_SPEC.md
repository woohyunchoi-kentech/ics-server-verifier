# 센서 RAW 값 Reveal API 명세서

## 개요

Reveal API는 권한 있는 운영자가 특정 센서의 RAW 값을 명시적으로 조회할 수 있도록 하는 관리자 전용 API입니다.

### 보안 원칙

1. **기본 모니터링 화면에서는 RAW 값 자동 노출 금지**
2. **운영자가 명시적으로 "Reveal" 버튼을 눌렀을 때만 서버가 RAW 값 반환**
3. **API 호출은 반드시 Admin API Key 인증 필수**
4. **로그에는 "reveal 요청 발생" 정도만 기록, RAW 값 전체는 로그에 남기지 않음**

---

## 인증 방식

Reveal API는 다음 두 가지 인증 방식을 지원합니다:

### 1. X-API-Key 헤더 (권장)

```http
X-API-Key: <admin_api_key>
```

### 2. Authorization Bearer 헤더

```http
Authorization: Bearer <admin_api_key>
```

### API Key 설정

API Key는 환경 변수로 관리됩니다:

```bash
# .env 파일 또는 환경 변수
ADMIN_API_KEYS=your_secure_admin_key_1,your_secure_admin_key_2
```

**개발 환경 기본값**: `dev_admin_key_12345`
**운영 환경**: 반드시 환경 변수로 강력한 키 설정 필요

### 인증 실패 응답

**401 Unauthorized**: 인증 정보가 없는 경우
```json
{
  "detail": "Authentication required. Provide X-API-Key or Authorization header"
}
```

**403 Forbidden**: 잘못된 API Key
```json
{
  "detail": "Invalid API key. Access denied"
}
```

---

## API 엔드포인트

### 1. GET /api/v1/reveal/latest

특정 센서의 최근 N개 RAW 값 조회

#### 요청 파라미터

| 파라미터 | 타입 | 필수 | 설명 | 기본값 | 제한 |
|----------|------|------|------|--------|------|
| `sensor` | string | ✅ | 센서 ID (예: DM-FT03, DM-PIT01) | - | - |
| `limit` | integer | ❌ | 조회할 최근 데이터 개수 | 20 | 1~100 |

#### 요청 예시

```bash
curl -H "X-API-Key: dev_admin_key_12345" \
  "http://localhost:8085/api/v1/reveal/latest?sensor=DM-FT03&limit=5"
```

#### 응답 예시 (200 OK)

```json
{
  "sensor": "DM-FT03",
  "count": 5,
  "items": [
    {
      "ts": "2025-11-15T15:27:36Z",
      "raw_value": 206.795,
      "scaled_value": 206794,
      "commitment": "0294D4EE0C1A75B6C8D9E0F1A2B3C4D5E6F7A8B9C0D1E2F3A4B5C6D7E8F9A0B1",
      "nonce": "0A33E54FCECEBB26DE6EEC90",
      "verified": true
    },
    {
      "ts": "2025-11-15T15:27:35Z",
      "raw_value": 205.123,
      "scaled_value": 205123,
      "commitment": "03A1B2C3D4E5F6A7B8C9D0E1F2A3B4C5D6E7F8A9B0C1D2E3F4A5B6C7D8E9F0A1",
      "nonce": "1B44F65GDFDCC37EF7FD01A1",
      "verified": true
    }
  ]
}
```

#### 에러 응답

**404 Not Found**: 센서 데이터가 없는 경우
```json
{
  "detail": "No data found for sensor: DM-FT03"
}
```

---

### 2. GET /api/v1/reveal/by-nonce

특정 nonce에 해당하는 센서 RAW 값 조회

#### 요청 파라미터

| 파라미터 | 타입 | 필수 | 설명 |
|----------|------|------|------|
| `sensor` | string | ✅ | 센서 ID (예: DM-FT03) |
| `nonce` | string | ✅ | 특정 요청의 nonce (hex string) |

#### 요청 예시

```bash
curl -H "X-API-Key: dev_admin_key_12345" \
  "http://localhost:8085/api/v1/reveal/by-nonce?sensor=DM-PIT01&nonce=02FA3087BC1D573D85E921B3"
```

#### 응답 예시 (200 OK)

```json
{
  "sensor": "DM-PIT01",
  "ts": "2025-11-15T15:29:30Z",
  "raw_value": 0.943,
  "scaled_value": 943,
  "commitment": "0257840160322B5967B6F363C59051E3D7E85A9FB0C1D2E3F4A5B6C7D8E9F0A1",
  "nonce": "02FA3087BC1D573D85E921B3",
  "verified": true
}
```

#### 에러 응답

**404 Not Found**: 해당 nonce 데이터가 없는 경우
```json
{
  "detail": "No data found for sensor=DM-PIT01, nonce=02FA3087BC1D573D85E921B3"
}
```

---

### 3. GET /api/v1/reveal/stats

Reveal 저장소 통계 조회

#### 요청 예시

```bash
curl -H "X-API-Key: dev_admin_key_12345" \
  "http://localhost:8085/api/v1/reveal/stats"
```

#### 응답 예시 (200 OK)

```json
{
  "total_stored": 1523,
  "total_sensors": 2,
  "sensors": {
    "DM-FT03": {
      "count": 1000,
      "max_capacity": 1000
    },
    "DM-PIT01": {
      "count": 523,
      "max_capacity": 1000
    }
  }
}
```

---

### 4. GET /api/v1/reveal/sensors

모든 센서 ID 목록 조회

#### 요청 예시

```bash
curl -H "X-API-Key: dev_admin_key_12345" \
  "http://localhost:8085/api/v1/reveal/sensors"
```

#### 응답 예시 (200 OK)

```json
{
  "sensors": [
    "DM-FT03",
    "DM-PIT01",
    "DM-TIT01"
  ],
  "count": 3
}
```

---

## 데이터 저장 방식

### RAW 값 저장 조건

Reveal API는 다음 조건을 모두 만족할 때 센서 데이터를 저장합니다:

1. `sensor` 필드가 있어야 함
2. `nonce` 필드가 있어야 함
3. `raw_value` 필드가 제공되어야 함 (float)

### Bulletproof 검증 요청 예시

센서 클라이언트는 다음과 같이 `raw_value`를 포함하여 검증 요청을 보내야 합니다:

```json
{
  "commitment": "0294D4EE0C1A75...",
  "proof": { ... },
  "range_min": 206794,
  "range_max": 206794,
  "sensor": "DM-FT03",
  "ts": 1763188056.632,
  "nonce": "0A33E54FCECEBB26DE6EEC90",
  "raw_value": 206.795,
  "opening": {
    "x": 206794,
    "r": "5CC640916A8BD63D..."
  }
}
```

### 저장소 특성

- **저장 방식**: 메모리 기반 링 버퍼
- **센서당 최대 저장**: 1000개 (초과 시 오래된 데이터 자동 삭제)
- **Thread-safe**: 동시 접근 안전
- **빠른 검색**: nonce 인덱스로 O(1) 조회

---

## 운영 시 유의사항

### 1. 사용 시나리오

#### 시나리오 A: 실시간 모니터링
```
1. 운영자가 웹 UI에서 센서 목록 확인
2. 특정 센서 (예: DM-FT03)에서 이상 징후 감지
3. "Reveal" 버튼 클릭
4. 최근 20개 RAW 값 조회하여 패턴 분석
```

#### 시나리오 B: 검증 실패 디버깅
```
1. 특정 검증 요청이 실패 (nonce: 02FA3087...)
2. 운영자가 해당 nonce로 상세 정보 조회
3. RAW 값과 commitment 확인하여 문제 원인 파악
```

#### 시나리오 C: 정기 점검
```
1. 일일/주간 리뷰 시 stats 엔드포인트 호출
2. 센서별 저장 현황 확인
3. 필요 시 최근 데이터 샘플링 조회
```

### 2. 보안 권장사항

1. **API Key 관리**
   - Production 환경에서는 반드시 강력한 API Key 사용 (최소 32자 이상)
   - API Key는 환경 변수로 관리, 코드에 하드코딩 금지
   - 주기적으로 API Key 교체 (예: 3개월마다)

2. **네트워크 제한**
   - Reveal API는 관리자 네트워크에서만 접근 가능하도록 방화벽 설정
   - HTTPS 사용 권장 (프록시 서버에서 TLS 종료)

3. **감사 로그**
   - 모든 Reveal API 요청은 로그에 기록됨
   - 정기적으로 로그 리뷰하여 비정상 접근 감지

### 3. 성능 고려사항

1. **메모리 사용량**
   - 센서당 1000개 × 센서 수 × 약 200바이트 ≈ 센서당 200KB
   - 100개 센서 시 약 20MB 메모리 사용

2. **조회 성능**
   - `/latest`: O(N) (N = limit, 최대 100)
   - `/by-nonce`: O(1) (nonce 인덱스 사용)
   - `/stats`: O(센서 수)

3. **저장 용량 관리**
   - 링 버퍼로 자동 관리, 수동 정리 불필요
   - 서버 재시작 시 데이터 소실 (메모리 기반)

### 4. 장애 대응

1. **저장소가 가득 찬 경우**
   - 자동으로 오래된 데이터 삭제됨
   - 필요 시 `max_entries_per_sensor` 증가 (코드 수정 필요)

2. **RAW 값 저장 실패**
   - 검증 자체는 정상 진행됨 (Reveal 저장은 Best Effort)
   - 로그에 WARNING 레벨로 기록됨

3. **인증 실패 급증**
   - 무단 접근 시도로 간주
   - 로그 모니터링 및 API Key 교체 고려

---

## 개발자 가이드

### 클라이언트 통합 예시

#### Python 클라이언트

```python
import requests

class RevealAPIClient:
    def __init__(self, base_url: str, api_key: str):
        self.base_url = base_url
        self.headers = {"X-API-Key": api_key}

    def get_latest(self, sensor: str, limit: int = 20):
        """최근 RAW 값 조회"""
        url = f"{self.base_url}/api/v1/reveal/latest"
        params = {"sensor": sensor, "limit": limit}
        response = requests.get(url, headers=self.headers, params=params)
        response.raise_for_status()
        return response.json()

    def get_by_nonce(self, sensor: str, nonce: str):
        """특정 nonce로 RAW 값 조회"""
        url = f"{self.base_url}/api/v1/reveal/by-nonce"
        params = {"sensor": sensor, "nonce": nonce}
        response = requests.get(url, headers=self.headers, params=params)
        response.raise_for_status()
        return response.json()

# 사용 예시
client = RevealAPIClient("http://localhost:8085", "dev_admin_key_12345")
data = client.get_latest("DM-FT03", limit=10)
print(f"Retrieved {data['count']} records for {data['sensor']}")
```

#### JavaScript 클라이언트

```javascript
class RevealAPIClient {
    constructor(baseURL, apiKey) {
        this.baseURL = baseURL;
        this.apiKey = apiKey;
    }

    async getLatest(sensor, limit = 20) {
        const url = `${this.baseURL}/api/v1/reveal/latest?sensor=${sensor}&limit=${limit}`;
        const response = await fetch(url, {
            headers: { 'X-API-Key': this.apiKey }
        });
        if (!response.ok) {
            throw new Error(`HTTP ${response.status}: ${response.statusText}`);
        }
        return await response.json();
    }

    async getByNonce(sensor, nonce) {
        const url = `${this.baseURL}/api/v1/reveal/by-nonce?sensor=${sensor}&nonce=${nonce}`;
        const response = await fetch(url, {
            headers: { 'X-API-Key': this.apiKey }
        });
        if (!response.ok) {
            throw new Error(`HTTP ${response.status}: ${response.statusText}`);
        }
        return await response.json();
    }
}

// 사용 예시
const client = new RevealAPIClient('http://localhost:8085', 'dev_admin_key_12345');
client.getLatest('DM-FT03', 10)
    .then(data => console.log(`Retrieved ${data.count} records`))
    .catch(err => console.error(err));
```

---

## FAQ

### Q1: RAW 값이 저장되지 않습니다

**원인**:
- 센서 클라이언트가 `raw_value` 필드를 보내지 않음
- `sensor` 또는 `nonce` 필드가 누락됨

**해결**:
1. 센서 클라이언트 코드에서 `raw_value` 필드 추가 확인
2. 서버 로그에서 `[REVEAL] Stored RAW value` 메시지 확인
3. 로그에 `[REVEAL] Failed to store RAW value` 경고가 있는지 확인

### Q2: 인증 오류가 발생합니다

**해결**:
1. API Key 환경 변수 설정 확인: `echo $ADMIN_API_KEYS`
2. 헤더 형식 확인: `X-API-Key: <key>` 또는 `Authorization: Bearer <key>`
3. 개발 환경에서는 기본 키 사용: `dev_admin_key_12345`

### Q3: 오래된 데이터가 조회되지 않습니다

**원인**:
- 링 버퍼 방식으로 센서당 최대 1000개만 저장
- 서버 재시작 시 메모리 데이터 소실

**해결**:
- 영구 저장이 필요하면 SQLite 백엔드 구현 필요 (향후 계획)
- 중요 데이터는 별도 로깅 시스템에 백업

---

## 변경 이력

| 버전 | 날짜 | 변경 내용 |
|------|------|-----------|
| 1.0 | 2025-11-15 | 초기 버전 작성 |

---

**문서 관리자**: ICS Bulletproof 서버 개발팀
**최종 업데이트**: 2025-11-15
