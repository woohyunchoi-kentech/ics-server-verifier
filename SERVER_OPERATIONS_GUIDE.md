# ICS Bulletproof Verifier 서버 운영 가이드

## 📋 목차

1. [서버 기본 운영](#서버-기본-운영)
2. [검증 모드](#검증-모드)
3. [환경 변수](#환경-변수)
4. [보안 기능](#보안-기능)
5. [응답 형식](#응답-형식)
6. [로깅 정책](#로깅-정책)
7. [테스트 예시](#테스트-예시)

---

## 서버 기본 운영

### 서버 권위 Fiat-Shamir (기본 동작)

**원칙:**
> "ZK_ONLY 요청을 받으면 스키마를 Pydantic V2로 검증하고, Fiat-Shamir 챌린지(y, z, x)는 **서버에서 계산한 값을 권위값**으로 사용해. 클라이언트가 challenges를 안 보내면 그대로 진행하고, 보냈다면 **대소문자 무시 비교**로 MATCH/MISMATCH를 로그에 남겨. VERIFY_MATH=false일 때는 챌린지 일치만 확인하고 수학적 검증은 건너뛴다."

**구현 상세:**
- **서버 계산**: 항상 서버가 FS 챌린지를 계산
- **클라이언트 챌린지**: 선택적 제공
  - 제공 시: 대소문자 무시 비교 (`client.y.upper() == server.y.upper()`)
  - 미제공 시: 서버 값이 권위값 ("Server-side FS authoritative")
- **수학적 검증**: `VERIFY_MATH=false`일 때 skip

**예시:**
```json
// 클라이언트 챌린지 제공
{
  "mode": "ZK_ONLY",
  "commitment": "034d77...",
  "proof": { ... },
  "challenges": {
    "y": "fba85be52776...",  // 대소문자 무관
    "z": "DBBED5A53753...",
    "x": "E9791E77ACCE..."
  }
}
```

**로그 출력:**
```
INFO | FS[y] result = FBA85BE52776426D547F4B2F2D7DBDFEDAA48D7B906D84AFC3E7FE0EF15C8B7B
INFO | FS[z] result = DBBED5A53753F44C472B861D1526AE7CF7C059B68AB7C9324CE9F8D3C06AD534
INFO | FS[x] result = E9791E77ACCE8DA1A6ED0A3C01CDABEC1814878275336C37759136E45BD5CEEA
INFO | CLIENT vs SERVER challenge comparison:
INFO |   y: MATCH (client=fba85be52776..., server=FBA85BE52776...)
INFO |   z: MATCH (client=DBBED5A53753..., server=DBBED5A53753...)
INFO |   x: MATCH (client=E9791E77ACCE..., server=E9791E77ACCE...)
INFO | client_challenges == server_challenges : True
```

---

## 검증 모드

### 1. ZK_ONLY (Zero-Knowledge)

**설명:** 완전한 Bulletproof 검증 (스키마 + FS 챌린지)

**필수 필드:**
- `commitment`: EC 포인트 (33 bytes, 66 hex, 02/03 prefix)
- `proof`: 전체 Bulletproof
  - `A`, `S`, `T1`, `T2`: EC 포인트
  - `tau_x`, `mu`, `t`: 32-byte 스칼라
  - `inner_product_proof`: `{L, R, a, b}`

**선택 필드:**
- `challenges`: `{y, z, x}` (미제공 시 서버 계산값 사용)

**응답:**
```json
{
  "ok": true,
  "mode": "ZK_ONLY",
  "message": "All challenges match",
  "server_challenges": { "y": "...", "z": "...", "x": "..." },
  "processing_time_ms": 0.626
}
```

### 2. RAW (검증 없음)

**설명:** 검증 없이 즉시 성공 반환 (최소 로깅)

**원칙:**
> "요청의 mode=RAW면 검증은 수행하지 말고 **ok=true, mode='RAW'**로 응답해. 로깅은 최소화하되 처리시간(ms)을 함께 남겨."

**요청:**
```json
{
  "mode": "RAW",
  "commitment": "034d77..."
}
```

**응답:**
```json
{
  "ok": true,
  "mode": "RAW",
  "message": "RAW mode: no verification performed",
  "processing_time_ms": 0.112
}
```

**로그 출력:** DEBUG 레벨만
```
DEBUG | RAW mode: no verification performed
```

### 3. 교차검증 모드 (클라이언트 챌린지 비교 강조)

**원칙:**
> "클라이언트가 보낸 **challenges(y, z, x)**가 있으면 서버 계산값과 모두 일치하는지 검사해. 하나라도 다르면 **ok=false와 reason='challenge-mismatch'**로 응답하고 로그에 어떤 축(y/z/x)이 불일치인지 남겨."

**챌린지 불일치 예시:**
```json
{
  "mode": "ZK_ONLY",
  "challenges": {
    "y": "FFFFFFFF...",  // 잘못된 값
    "z": "DBBED5A5...",
    "x": "E9791E77..."
  }
}
```

**응답:**
```json
{
  "ok": false,
  "mode": "ZK_ONLY",
  "reason": "challenge-mismatch",
  "message": "Challenge mismatch: y",
  "server_challenges": {
    "y": "FBA85BE5...",
    "z": "DBBED5A5...",
    "x": "E9791E77..."
  },
  "processing_time_ms": 0.526
}
```

**로그 출력:**
```
INFO | CLIENT vs SERVER challenge comparison:
INFO |   y: MISMATCH (client=FFFFFFFF..., server=FBA85BE5...)
INFO |   z: MATCH (client=DBBED5A5..., server=DBBED5A5...)
INFO |   x: MATCH (client=E9791E77..., server=E9791E77...)
INFO | client_challenges == server_challenges : False
```

---

## 환경 변수

### 환경 변수 및 도메인 고정

**원칙:**
> "운영 기본값은 **VERIFY_MATH=false**로 두고, 필요할 때만 true로 바꿔 재시작해. BP_DOMAIN=ICS_BULLETPROOF_VERIFIER_v1, **n=32**를 서버 전역 설정으로 고정하고, 페이로드의 metadata.domain/metadata.n과 불일치 시 경고 로그를 남겨."

### 기본 설정

```bash
# 기본값
export VERIFY_MATH=false
export BP_DOMAIN=ICS_BULLETPROOF_VERIFIER_v1
```

| 환경 변수 | 기본값 | 설명 |
|----------|--------|------|
| `VERIFY_MATH` | `false` | `true`일 때만 수학적 검증 수행 |
| `BP_DOMAIN` | `ICS_BULLETPROOF_VERIFIER_v1` | 도메인 분리 태그 |
| `DEFAULT_N` | `32` (코드 내 고정) | 벡터 크기 |

### 도메인/n 불일치 경고

**페이로드에서 다른 값 수신 시:**
```json
{
  "metadata": {
    "domain": "WRONG_DOMAIN",  // != ICS_BULLETPROOF_VERIFIER_v1
    "n": 64                     // != 32
  }
}
```

**로그 출력:**
```
WARNING | ⚠️  Domain mismatch: payload.metadata.domain='WRONG_DOMAIN' != server DOMAIN_TAG='ICS_BULLETPROOF_VERIFIER_v1'
WARNING | ⚠️  n value mismatch: payload.metadata.n=64 != server DEFAULT_N=32
```

---

## 보안 기능

### Nonce 재사용 방지 (5분 TTL)

**원칙:**
> "nonce 재사용을 5분 TTL 캐시로 차단해. 같은 센서가 같은 nonce로 다시 오면 즉시 거절하고 경고 로그를 남겨."

**구현:**
- TTL: 300초 (5분)
- Key: `(sensor_id, nonce)`
- 재사용 감지 시 즉시 거절

**테스트 예시:**

```python
# 첫 번째 요청 (성공)
{
  "sensor": "SENSOR_001",
  "nonce": "abc123def456",
  "mode": "ZK_ONLY",
  ...
}
# → {"ok": true}

# 두 번째 요청 (같은 nonce, 실패)
{
  "sensor": "SENSOR_001",
  "nonce": "abc123def456",  # 재사용!
  "mode": "ZK_ONLY",
  ...
}
# → {"ok": false, "error": "nonce-reuse"}
```

**응답:**
```json
{
  "ok": false,
  "error": "nonce-reuse",
  "message": "Nonce reuse detected for sensor 'SENSOR_001'",
  "processing_time_ms": 0.131
}
```

**로그 출력:**
```
WARNING | ⚠️  Nonce reuse detected: sensor=SENSOR_001, nonce=abc123def456...
```

### HTTPS 권장 (운영 환경)

**원칙:**
> "운영 환경에서는 HTTPS만 허용하고, 필요하면 HMAC 태그(센서별 비밀키)로 페이로드 무결성을 추가 검증해."

**설정 예시 (Nginx):**
```nginx
server {
    listen 443 ssl;
    server_name verifier.example.com;

    ssl_certificate /path/to/cert.pem;
    ssl_certificate_key /path/to/key.pem;

    location /api/v1/verify/bulletproof {
        proxy_pass http://127.0.0.1:8085;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

---

## 응답 형식

### 응답 형식 고정

**원칙:**
> 성공 시: `{"ok": true, "mode": "<MODE>", "server_challenges": {"y":..., "z":..., "x":...}}`
> 챌린지 불일치: `{"ok": false, "reason": "challenge-mismatch"}`
> 스키마 오류: `{"ok": false, "error": "invalid-schema", "message": "<설명>"}`
> 처리시간은 항상 ms 단위로 로그에 남겨.

### 1. 성공 (챌린지 일치)

```json
{
  "ok": true,
  "mode": "ZK_ONLY",
  "message": "All challenges match",
  "server_challenges": {
    "y": "FBA85BE52776426D547F4B2F2D7DBDFEDAA48D7B906D84AFC3E7FE0EF15C8B7B",
    "z": "DBBED5A53753F44C472B861D1526AE7CF7C059B68AB7C9324CE9F8D3C06AD534",
    "x": "E9791E77ACCE8DA1A6ED0A3C01CDABEC1814878275336C37759136E45BD5CEEA"
  },
  "processing_time_ms": 0.626
}
```

### 2. 성공 (서버 권위, 클라이언트 챌린지 없음)

```json
{
  "ok": true,
  "mode": "ZK_ONLY",
  "message": "Server-side FS authoritative (no client challenges)",
  "server_challenges": {
    "y": "FBA85BE52776426D547F4B2F2D7DBDFEDAA48D7B906D84AFC3E7FE0EF15C8B7B",
    "z": "DBBED5A53753F44C472B861D1526AE7CF7C059B68AB7C9324CE9F8D3C06AD534",
    "x": "E9791E77ACCE8DA1A6ED0A3C01CDABEC1814878275336C37759136E45BD5CEEA"
  },
  "processing_time_ms": 0.541
}
```

### 3. 실패 (챌린지 불일치)

```json
{
  "ok": false,
  "mode": "ZK_ONLY",
  "reason": "challenge-mismatch",
  "message": "Challenge mismatch: y",
  "server_challenges": {
    "y": "FBA85BE52776426D547F4B2F2D7DBDFEDAA48D7B906D84AFC3E7FE0EF15C8B7B",
    "z": "DBBED5A53753F44C472B861D1526AE7CF7C059B68AB7C9324CE9F8D3C06AD534",
    "x": "E9791E77ACCE8DA1A6ED0A3C01CDABEC1814878275336C37759136E45BD5CEEA"
  },
  "processing_time_ms": 0.526
}
```

### 4. 실패 (스키마 오류)

```json
{
  "ok": false,
  "error": "invalid-schema",
  "message": "mode='ZK_ONLY' requires 'proof' field",
  "hint": "Include full Bulletproof in 'proof' field: {A, S, T1, T2, tau_x, mu, t, inner_product_proof}",
  "processing_time_ms": 0.222
}
```

### 5. 실패 (Nonce 재사용)

```json
{
  "ok": false,
  "error": "nonce-reuse",
  "message": "Nonce reuse detected for sensor 'SENSOR_001'",
  "processing_time_ms": 0.131
}
```

### 6. RAW 모드

```json
{
  "ok": true,
  "mode": "RAW",
  "message": "RAW mode: no verification performed",
  "processing_time_ms": 0.112
}
```

---

## 로깅 정책

### 레벨별 로깅

| 레벨 | 내용 |
|------|------|
| **INFO** | FS[y/z/x] 결과, 챌린지 비교, 성공/실패 메시지, 처리시간 |
| **WARNING** | 도메인/n 불일치, Nonce 재사용, 챌린지 불일치 |
| **ERROR** | 스키마 검증 실패, 내부 에러 |
| **DEBUG** | RAW 모드, 상세 디버깅 (운영 환경에서는 비활성화) |

### 주요 로그 예시

#### 성공 케이스
```
INFO | Bulletproof verification request received
INFO | Verification mode: ZK_ONLY
INFO | FS[y] = H(domain='ICS_BULLETPROOF_VERIFIER_v1' || n=32 || A=0368f80f... || S=02cc2b44...)
INFO | FS[y] result = FBA85BE52776426D547F4B2F2D7DBDFEDAA48D7B906D84AFC3E7FE0EF15C8B7B
INFO | FS[z] = H(domain || n || A || S || y)
INFO | FS[z] result = DBBED5A53753F44C472B861D1526AE7CF7C059B68AB7C9324CE9F8D3C06AD534
INFO | FS[x] = H(domain || n || T1=03814b85... || T2=03eac759... || z)
INFO | FS[x] result = E9791E77ACCE8DA1A6ED0A3C01CDABEC1814878275336C37759136E45BD5CEEA
INFO | CLIENT vs SERVER challenge comparison:
INFO |   y: MATCH (client=FBA85BE5..., server=FBA85BE5...)
INFO |   z: MATCH (client=DBBED5A5..., server=DBBED5A5...)
INFO |   x: MATCH (client=E9791E77..., server=E9791E77...)
INFO | client_challenges == server_challenges : True
INFO | VERIFY_MATH=false: skipping mathematical verification
INFO | ✅ Verification SUCCESS: All challenges match
INFO | Processing time: 0.626ms
```

#### 챌린지 불일치
```
WARNING | ❌ Challenge mismatch: Challenge mismatch: y
```

#### Nonce 재사용
```
WARNING | ⚠️  Nonce reuse detected: sensor=SENSOR_001, nonce=abc123def456...
```

#### 도메인 불일치
```
WARNING | ⚠️  Domain mismatch: payload.metadata.domain='WRONG_DOMAIN' != server DOMAIN_TAG='ICS_BULLETPROOF_VERIFIER_v1'
```

---

## 테스트 예시

### 1. 정상 검증 (클라이언트 챌린지 제공)

```bash
python3 -c "
import requests
data = {
    'mode': 'ZK_ONLY',
    'sensor': 'SENSOR_001',
    'nonce': 'unique_nonce_123',
    'commitment': '034d77548d572a8e965219fff17f091b3791a2d8523b0057499a40fac091b4f6ac',
    'proof': {
        'A': '0368f80f288e58e1e42127c928ae9e5ca4ef9bc70ad754d5373fa6832d3d17b4fc',
        'S': '02cc2b44dae7da3e24d9e228dc36efbdbd6c16fb7a527013d8f3dbc2edefcd68ac',
        'T1': '03814b852f2ff6d828e7a3f83eabc357ac2090c4ed162199c997a3ad4b04bb4b52',
        'T2': '03eac7594fd693d586f1de7c58ee630e71129cf650b0e0516daaf959f615ca408c',
        'tau_x': '3A377B7A12372A2CE9B7DB5A7702F29D6C30412F2262C766FFDA824133738947',
        'mu': '65CD85652F49E9E4B3E8479AFE37FEFC23633A4E85D2956074C16B9A14AA618C',
        't': '0D5914402639857A98E1298D30C0DA736EBE7A62907AD2212F42B999619BC402',
        'inner_product_proof': {'L': [], 'R': [], 'a': '0'*64, 'b': '0'*64}
    },
    'challenges': {
        'y': 'FBA85BE52776426D547F4B2F2D7DBDFEDAA48D7B906D84AFC3E7FE0EF15C8B7B',
        'z': 'DBBED5A53753F44C472B861D1526AE7CF7C059B68AB7C9324CE9F8D3C06AD534',
        'x': 'E9791E77ACCE8DA1A6ED0A3C01CDABEC1814878275336C37759136E45BD5CEEA'
    }
}
print(requests.post('http://localhost:8085/api/v1/verify/bulletproof', json=data).json())
"
```

### 2. 챌린지 불일치 테스트

```python
data['challenges']['y'] = 'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF'
# → {"ok": false, "reason": "challenge-mismatch", "message": "Challenge mismatch: y"}
```

### 3. Nonce 재사용 테스트

```python
# 첫 요청
requests.post('http://localhost:8085/api/v1/verify/bulletproof', json=data)
# → {"ok": true}

# 같은 nonce로 재요청
requests.post('http://localhost:8085/api/v1/verify/bulletproof', json=data)
# → {"ok": false, "error": "nonce-reuse"}
```

### 4. RAW 모드 테스트

```python
data = {
    'mode': 'RAW',
    'commitment': '034d77548d572a8e965219fff17f091b3791a2d8523b0057499a40fac091b4f6ac'
}
# → {"ok": true, "mode": "RAW", "message": "RAW mode: no verification performed"}
```

---

## 서버 관리 명령어

### 서버 시작
```bash
cd /home/woohyunchoi/ics-server-verifier
source venv/bin/activate
export VERIFY_MATH=false
export BP_DOMAIN=ICS_BULLETPROOF_VERIFIER_v1
python3 server_integrated.py
```

### 서버 상태 확인
```bash
ps aux | grep server_integrated
ss -tlnp | grep 8085
```

### 로그 확인
```bash
tail -f logs/server.log
```

### Health Check
```bash
curl http://localhost:8085/health
```

### 서버 중지
```bash
fuser -k 8085/tcp
```

---

## 요약 체크리스트

| 기능 | 상태 | 설명 |
|------|------|------|
| ✅ Pydantic V2 스키마 검증 | 완료 | ZK_ONLY 모드 필수 필드 검증 |
| ✅ Fiat-Shamir 챌린지 계산 | 완료 | y, z, x 서버 권위값 |
| ✅ 대소문자 무시 비교 | 완료 | `client.y.upper() == server.y.upper()` |
| ✅ RAW 모드 최소 로깅 | 완료 | DEBUG 레벨만 출력 |
| ✅ Nonce 재사용 방지 (5분 TTL) | 완료 | (sensor, nonce) 캐시 |
| ✅ 도메인/n 불일치 경고 | 완료 | WARNING 로그 출력 |
| ✅ 환경 변수 (VERIFY_MATH=false) | 완료 | 수학적 검증 skip |
| ✅ 응답 형식 고정 | 완료 | ok, reason, error 필드 |
| ✅ 처리시간 로깅 (ms) | 완료 | 모든 응답에 포함 |

**모든 요구사항 충족 완료!** 🎉
