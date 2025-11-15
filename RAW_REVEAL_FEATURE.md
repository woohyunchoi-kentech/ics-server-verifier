# RAW 값 조회 기능 (RAW Reveal Feature)

## 개요

대시보드에서 ZK_ONLY 이벤트의 RAW 값을 조회할 수 있는 기능이 추가되었습니다.

## 구현된 기능

### 1. 감사 로그 (Audit Log)
- **파일**: `api/utils/audit_log.py`
- **로그 위치**: `logs/audit.log`
- RAW 값 조회 시도가 모두 기록됩니다
- 기록 정보: 타임스탬프, 센서 ID, 이벤트 타임스탬프, nonce, 결과, RAW 값, 요청자 IP

### 2. 내부 API 엔드포인트
- **파일**: `api/raw_reveal_endpoint.py`
- **엔드포인트**: `POST /api/v1/internal/request-raw`
- **요청 형식**:
```json
{
  "sensor_id": "SENSOR_001",
  "event_ts": 1763032332.317,
  "nonce": "abc123..."
}
```

- **응답 형식** (성공):
```json
{
  "ok": true,
  "raw_value": 25.7,
  "sensor_id": "SENSOR_001",
  "event_ts": 1763032332.317,
  "processing_time_ms": 45.123
}
```

### 3. 센서 통신
- 내부 API가 센서의 `/api/v1/reveal-raw` 엔드포인트로 요청 전달
- 센서 URL 형식: `http://{sensor_id}:8084/api/v1/reveal-raw`
- 타임아웃: 5초

### 4. 메트릭 추적
- RAW 조회 시도가 `RAW_REVEAL` 모드로 메트릭에 기록됩니다
- 성공/실패 여부, 레이턴시, 실패 사유 등이 기록됩니다

### 5. 대시보드 UI
- **"🔍 Reveal RAW" 버튼**: ZK_ONLY 성공 이벤트에만 표시
- **모달 팝업**: RAW 값 조회 결과를 표시
- **Action 컬럼**: 테이블에 새로 추가됨

## 보안 및 감사

### 감사 로그
모든 RAW 값 조회 시도가 기록됩니다:
- 성공 시: RAW 값과 함께 기록
- 실패 시: 실패 사유와 함께 기록
- 요청자 IP 주소 기록

### 메트릭 기록
대시보드에서 조회한 횟수, 성공률 등을 모니터링할 수 있습니다.

## 주의사항

### Nonce 저장
현재 구현에서는 nonce를 저장하지 않습니다. 프로덕션 환경에서는:
1. ZK_ONLY 검증 시 nonce를 메트릭과 함께 저장
2. RAW 조회 시 저장된 nonce 사용
3. 또는 센서 측에서 event_ts만으로 검증 가능하도록 구현

### 센서 URL 구성
현재는 `http://{sensor_id}:8084` 형식으로 간단히 구성합니다.
프로덕션에서는:
- 센서 레지스트리/설정 파일에서 URL 조회
- DNS 또는 서비스 디스커버리 사용

## 테스트

```bash
# 내부 API 직접 호출 테스트
curl -X POST http://localhost:8085/api/v1/internal/request-raw \
  -H "Content-Type: application/json" \
  -d '{
    "sensor_id": "SENSOR_001",
    "event_ts": 1763032332.317,
    "nonce": "test_nonce_12345"
  }'
```

## 로그 확인

```bash
# 감사 로그 확인
tail -f logs/audit.log

# 서버 로그에서 RAW 조회 확인
grep "RAW reveal" logs/server.log
```

## 다음 단계

1. Nonce 저장 기능 구현
2. 센서 레지스트리 통합
3. RAW 조회 권한 관리
4. 조회 횟수 제한 (Rate Limiting)
