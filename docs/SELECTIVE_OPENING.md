# Selective Opening Verification

## 개요

ICS Server Verifier는 **선택적 공개(Selective Opening)** 기능을 지원합니다. 이를 통해 알림(Alert) 패킷에 대해서는 센서 값을 직접 공개하여 빠르게 검증하고, 일반 패킷은 영지식 증명(Zero-Knowledge Proof)으로 개인정보를 보호할 수 있습니다.

## 지원 모드

서버는 4가지 검증 모드를 지원합니다:

### 1. `zk_only` (기본값)
- **용도**: 기존 클라이언트와의 후방 호환성
- **동작**: Bulletproof 영지식 증명만 검증
- **사용 사례**: 개인정보 보호가 필요한 모든 센서 데이터

### 2. `normal`
- **용도**: 일반 센서 데이터 전송
- **동작**: ZK 증명 검증
- **사용 사례**: 실시간 모니터링 데이터

### 3. `alert` (선택적 공개)
- **용도**: 긴급 알림 패킷
- **동작**: Pedersen Commitment Opening 검증 (`V = x·G + r·H`)
- **특징**:
  - ZK 증명 없이도 검증 가능 (빠른 응답)
  - 센서 값 `x`와 블라인딩 팩터 `r`을 공개
  - 변조 감지 가능
- **사용 사례**: 임계값 초과 알림, 이상 감지 알림

### 4. `raw`
- **용도**: 데이터 저장 및 로깅
- **동작**: 검증 없이 저장만 수행
- **사용 사례**: 비교 테스트, 원본 데이터 보존

## API 요청 형식

### Alert 모드 예시

```json
{
  "commitment": "034d77548d572a8e965219fff17f091b...",
  "range_min": 0,
  "range_max": 100000,
  "type": "alert",
  "sensor": "TEMP_01",
  "ts": 1699999999.123,
  "nonce": "abc123def456",
  "opening": {
    "x": 85000,
    "r": 12345678
  }
}
```

### 필드 설명

| 필드 | 타입 | 필수 | 설명 |
|------|------|------|------|
| `commitment` | string | ✓ | Pedersen commitment (hex) |
| `proof` | object | | Bulletproof 증명 데이터 |
| `range_min` | int | ✓ | 범위 최소값 |
| `range_max` | int | ✓ | 범위 최대값 |
| `type` | string | | 검증 모드 (기본: "zk_only") |
| `sensor` | string | | 센서 식별자 |
| `ts` | float | | 타임스탬프 (Unix epoch) |
| `nonce` | string | | Replay 방지용 Nonce |
| `opening` | object | | 선택적 공개 데이터 {x, r} |

## API 응답 형식

### Alert 모드 응답

```json
{
  "success": true,
  "verified": true,
  "processing_time_ms": 1.23,
  "algorithm": "Bulletproof",
  "timestamp": 1699999999,
  "error_message": null,
  "details": {
    "mode": "alert",
    "zk_ok": false,
    "opening_ok": true,
    "sensor": "TEMP_01",
    "commitment": "034d77548d..."
  }
}
```

### 응답 필드

| 필드 | 타입 | 설명 |
|------|------|------|
| `verified` | bool | 전체 검증 결과 |
| `details.mode` | string | 사용된 검증 모드 |
| `details.zk_ok` | bool | ZK 증명 검증 결과 (Alert 시) |
| `details.opening_ok` | bool | Opening 검증 결과 (Alert 시) |
| `processing_time_ms` | float | 처리 시간 (밀리초) |

## 암호학적 검증

### Pedersen Commitment Opening

Alert 모드에서는 다음을 검증합니다:

```
V' = x·G + r·H
```

- `V`: 수신한 commitment
- `V'`: 공개된 `x`, `r`로 재계산한 commitment
- 검증: `V == V'`

서버와 클라이언트는 동일한 곡선(secp256k1)과 기저점(G, H)을 사용해야 합니다.

### 곡선 파라미터

- **곡선**: secp256k1 (EcGroup 714)
- **G**: 곡선의 기본 생성원
- **H**: `H = hash(G || "bulletproof_h") * G`

## Replay Attack 방지

서버는 선택적으로 Replay Attack을 방지합니다:

- **키**: `(sensor, nonce)` 튜플
- **TTL**: 10분 (기본값)
- **동작**:
  1. 요청 수신 시 `(sensor, nonce)` 조회
  2. 이미 사용된 nonce면 거부
  3. 새로운 nonce면 캐시에 저장 후 검증 진행

**Note**: Multi-worker 환경에서는 각 worker가 독립적인 캐시를 갖습니다. Production 환경에서는 Redis 등 외부 캐시 사용을 권장합니다.

## 테스트

전체 모드 테스트 실행:

```bash
python3 tests/test_selective_opening.py
```

### 테스트 항목

1. ✅ RAW 모드: 저장만 수행
2. ✅ ZK_ONLY 모드: 후방 호환성
3. ✅ ALERT 모드 (유효): 올바른 opening 검증
4. ✅ ALERT 모드 (무효): 변조 감지
5. ⚠️  Replay Attack 방지 (multi-worker 제한)

## 성능

| 모드 | 평균 처리 시간 |
|------|---------------|
| RAW | ~0.2ms |
| ALERT (Opening) | ~1ms |
| ZK_ONLY | ~4ms |
| NORMAL | ~4ms |

## 정책 권장사항

### Alert 모드 사용 시
- ✅ **권장**: 임계값 초과, 이상 감지 등 긴급 상황
- ✅ **장점**: 빠른 검증 (ZK 대비 4배), 변조 감지
- ⚠️  **주의**: 센서 값이 공개되므로 민감한 데이터는 제외

### ZK_ONLY/NORMAL 모드 사용 시
- ✅ **권장**: 일반 센서 데이터, 개인정보 포함 데이터
- ✅ **장점**: 완전한 영지식 증명, 값 비공개
- ⚠️  **주의**: 처리 시간 증가 (~4ms)

## 구현 세부사항

### 변경된 파일

1. **crypto/curve.py**: 곡선 초기화 및 Opening 검증
2. **api/schemas.py**: 확장된 요청/응답 스키마
3. **api/endpoints.py**: 모드별 검증 로직
4. **api/utils/replay_cache.py**: TTL 기반 Nonce 캐시

### 기존 코드 영향

- ✅ **완전한 후방 호환성**: 기존 클라이언트는 수정 불필요
- ✅ **ZK 검증 로직 보존**: `bulletproof_verifier` 변경 없음
- ✅ **성능 영향 없음**: 기존 모드는 동일한 성능 유지

## 예제 코드

### Python Client (Alert Mode)

```python
from petlib.ec import EcGroup
from petlib.bn import Bn
from hashlib import sha256
import requests
import time

# 곡선 초기화
group = EcGroup(714)
g = group.generator()

# H 생성
g_bytes = g.export()
h_hash = sha256(g_bytes + b"bulletproof_h").digest()
h_scalar = Bn.from_binary(h_hash) % group.order()
h = h_scalar * g

# Commitment 생성
x = 85000  # 센서 값 (×1000 스케일)
r = 12345678  # 블라인딩 팩터
V = x * g + r * h

# Alert 요청
payload = {
    "commitment": V.export().hex(),
    "range_min": 0,
    "range_max": 100000,
    "type": "alert",
    "sensor": "TEMP_01",
    "ts": time.time(),
    "nonce": "unique_nonce_123",
    "opening": {"x": x, "r": r}
}

response = requests.post(
    "http://localhost:8085/api/v1/verify/bulletproof",
    json=payload
)

result = response.json()
print(f"Verified: {result['verified']}")
print(f"Opening OK: {result['details']['opening_ok']}")
```

## 문의 및 기여

문제 보고 또는 기능 제안은 GitHub Issues를 통해 제출해주세요.
