# PRODUCTION MODE 전환 가이드

## 개요

ICS Bulletproof 검증 서버의 Development Mode에서 Production Mode로 전환하는 절차와 체크리스트입니다.

---

## 모드별 동작 방식

### Development Mode (BULLETPROOF_DEV_MODE=true)
**목적**: ICS 센서 프라이버시 연구용 빠른 프로토타이핑

**검증 방식**:
- ✅ 구조적 검증만 수행 (IPP L/R 포인트 형식 검증)
- ❌ 메인 그룹 방정식 건너뛰기 (left == right 체크 안 함)
- ⚡ 빠른 검증 속도 (~17ms)

**사용 시점**:
- 센서-검증서버 통신 프로토콜 개발 단계
- Generator 일치 여부 확인 단계
- 네트워크 연결성 테스트

---

### Production Mode (BULLETPROOF_DEV_MODE=false)
**목적**: 실제 운영 환경에서 완전한 암호학적 보안 제공

**검증 방식**:
- ✅ 메인 그룹 방정식 완전 검증 (left == right)
- ✅ Inner Product Argument 완전 검증
- ✅ Fiat-Shamir 챌린지 일치 여부 확인
- 🔒 완전한 영지식 범위 증명 보안 제공

**사용 시점**:
- 실제 ICS 센서 데이터 보호가 필요한 운영 환경
- 모든 generator가 일치하고 프로토콜이 안정화된 후

---

## 진단 도구 사용 가이드

Production Mode 전환을 위한 새로운 진단 도구들이 추가되었습니다. 이 도구들을 사용하여 클라이언트-서버 간 generator 및 delta 계산 일치 여부를 정밀하게 검증할 수 있습니다.

### 도구 1: dump_generators_server()

**목적**: 서버의 generator를 JSON 파일로 덤프하여 클라이언트 generator와 비교 가능하게 만듦

**사용법**:
```python
# Python 인터랙티브 셸 또는 스크립트에서
from crypto.bulletproof_verifier import BulletproofVerifier

verifier = BulletproofVerifier(bit_length=32)
output_path = verifier.dump_generators_server("crypto/debug_generators_server.json")
print(f"Server generators dumped to: {output_path}")
```

**출력 파일 구조**:
```json
{
  "curve": "secp256k1",
  "group_nid": 714,
  "domain": "ICS_BULLETPROOF_VERIFIER_v1",
  "generator_scheme": "deterministic_hash_based",
  "n": 32,
  "G": "hex...",
  "H": "hex...",
  "G_vec": ["hex...", ...],
  "H_vec": ["hex...", ...]
}
```

---

### 도구 2: compare_generators()

**목적**: 클라이언트와 서버의 generator JSON 파일을 비교하여 불일치 찾기

**사용법**:
```python
from crypto.bulletproof_verifier import BulletproofVerifier

# 두 파일 비교 (static method)
match = BulletproofVerifier.compare_generators(
    client_path="crypto/debug_generators_client.json",
    server_path="crypto/debug_generators_server.json"
)

if match:
    print("✅ All generators match perfectly!")
else:
    print("❌ Generator mismatch detected - check logs for details")
```

**출력 예시 (일치)**:
```
Generator Comparison
====================================================================================================
Comparing: crypto/debug_generators_client.json vs crypto/debug_generators_server.json

Metadata:
  curve: secp256k1 ✅
  domain: ICS_BULLETPROOF_VERIFIER_v1 ✅
  generator_scheme: deterministic_hash_based ✅
  n: 32 ✅

G (generator): ✅ MATCH
H (blinding generator): ✅ MATCH
G_vec: ✅ ALL 32 ELEMENTS MATCH
H_vec: ✅ ALL 32 ELEMENTS MATCH

Summary:
  Total mismatches: 0
  ✅ All generators match perfectly!
====================================================================================================
```

**출력 예시 (불일치)**:
```
Generator Comparison
====================================================================================================
G (generator): ❌ MISMATCH
  Client: 0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798
  Server: 0379be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798

H (blinding generator): ✅ MATCH

G_vec: ❌ MISMATCH - 5 out of 32 elements differ
  Element 0: ❌ MISMATCH
  Element 1: ✅ MATCH
  ...

Summary:
  Total mismatches: 6
  ❌ Generators do NOT match - see details above
====================================================================================================
```

---

### 도구 3: compare_delta_with_client()

**목적**: 클라이언트가 계산한 delta(y,z)와 서버 계산 결과 비교

**사용법**:
```python
from crypto.bulletproof_verifier import BulletproofVerifier

verifier = BulletproofVerifier(bit_length=32)

# 클라이언트 debug_proof JSON에서 추출한 값
y_hex = "a1b2c3d4..."
z_hex = "e5f6a7b8..."
expected_delta_hex = "12345678..."

match = verifier.compare_delta_with_client(
    y_hex=y_hex,
    z_hex=z_hex,
    expected_delta_hex=expected_delta_hex,
    n=32
)

if match:
    print("✅ Delta calculation matches client")
else:
    print("❌ Delta calculation mismatch - formula difference detected")
```

**출력 예시**:
```
Delta Comparison
====================================================================================================
y:              a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2
z:              e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6
n:              32

Server delta:   12345678abcdef0123456789abcdef0123456789abcdef0123456789abcdef01
Client delta:   12345678abcdef0123456789abcdef0123456789abcdef0123456789abcdef01

Formula: delta(y,z) = (z - z²) * Σ_{i=0..31} y^i  -  z³ * Σ_{i=0..31} 2^i

Result: ✅ MATCH
====================================================================================================
```

---

### 도구 4: verify_from_client_debug()

**목적**: 클라이언트 debug_proof_*.json 파일을 로드하여 서버에서 재현 검증

**사용법**:
```python
from crypto.bulletproof_verifier import BulletproofVerifier

verifier = BulletproofVerifier(bit_length=32)

result = verifier.verify_from_client_debug(
    debug_json_path="crypto/debug_proof_DM-FT03_206794.json"
)

print(f"Sensor: {result['sensor_id']}")
print(f"Server generators match: {result['server_generators_match']}")
print(f"Client generators match: {result['client_generators_match']}")
print(f"Delta match: {result['delta_match']}")
print(f"Diagnosis: {result['diagnosis']}")
```

**출력 예시 (성공)**:
```
Client Debug Proof Verification
====================================================================================================
Loaded: crypto/debug_proof_DM-FT03_206794.json
Sensor: DM-FT03
n: 32

=== Test 1: Using SERVER generators (self.g, self.h) ===

Left  = t·G + tau_x·H
      = 027a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2

Right = V·z² + delta·G + T1·x + T2·x²
      = 027a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2

Result: ✅ Left == Right → EQUATION MATCH with server generators

=== Test 2: Delta comparison ===
Server delta: 12345678abcdef0123456789abcdef0123456789abcdef0123456789abcdef01
Client delta: 12345678abcdef0123456789abcdef0123456789abcdef0123456789abcdef01
Result: ✅ MATCH

=== Final Diagnosis ===
✅ SUCCESS: Main equation verifies with server generators
✅ Delta calculation matches client
→ Server is ready for PRODUCTION MODE

====================================================================================================
```

**출력 예시 (실패 - Generator 불일치)**:
```
Client Debug Proof Verification
====================================================================================================
Loaded: crypto/debug_proof_DM-FT03_206794.json
Sensor: DM-FT03
n: 32

=== Test 1: Using SERVER generators (self.g, self.h) ===

Left  = t·G + tau_x·H
      = 027a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2

Right = V·z² + delta·G + T1·x + T2·x²
      = 03ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff

Result: ❌ Left != Right → EQUATION MISMATCH with server generators

=== Test 2: Using CLIENT generators (from JSON) ===

Left  = t·G_client + tau_x·H_client
      = 02a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2

Right = V·z² + delta·G_client + T1·x + T2·x²
      = 02a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2

Result: ✅ Left == Right → EQUATION MATCH with client generators

=== Test 3: Delta comparison ===
Server delta: 12345678abcdef0123456789abcdef0123456789abcdef0123456789abcdef01
Client delta: 12345678abcdef0123456789abcdef0123456789abcdef0123456789abcdef01
Result: ✅ MATCH

=== Final Diagnosis ===
❌ GENERATOR MISMATCH: Server generators differ from client
→ Action required:
  1. Run dump_generators_server() to create server generator dump
  2. Run compare_generators() to see exact differences
  3. Update server to use client generators OR
  4. Update client to use server generators
  5. Ensure both use same generator_scheme and domain tag

====================================================================================================
```

---

### 통합 진단 워크플로우

**시나리오**: 서버에서 left != right 실패가 발생하지만 클라이언트는 성공 보고

**Step-by-Step 진단**:

```bash
# 1. 서버 generator 덤프
python3 -c "
from crypto.bulletproof_verifier import BulletproofVerifier
verifier = BulletproofVerifier(bit_length=32)
verifier.dump_generators_server('crypto/debug_generators_server.json')
print('✓ Server generators dumped')
"

# 2. Generator 비교
python3 -c "
from crypto.bulletproof_verifier import BulletproofVerifier
match = BulletproofVerifier.compare_generators(
    'crypto/debug_generators_client.json',
    'crypto/debug_generators_server.json'
)
print(f'Generator match: {match}')
"

# 3. Delta 비교 (클라이언트 debug_proof에서 값 추출)
python3 -c "
import json
from crypto.bulletproof_verifier import BulletproofVerifier

with open('crypto/debug_proof_DM-FT03_206794.json') as f:
    data = json.load(f)

verifier = BulletproofVerifier(bit_length=32)
match = verifier.compare_delta_with_client(
    y_hex=data['y'],
    z_hex=data['z'],
    expected_delta_hex=data['delta_yz'],
    n=32
)
print(f'Delta match: {match}')
"

# 4. 전체 증명 재현 검증
python3 -c "
from crypto.bulletproof_verifier import BulletproofVerifier
verifier = BulletproofVerifier(bit_length=32)
result = verifier.verify_from_client_debug('crypto/debug_proof_DM-FT03_206794.json')
print(f\"Diagnosis: {result['diagnosis']}\")
print(f\"Server generators match: {result['server_generators_match']}\")
print(f\"Client generators match: {result['client_generators_match']}\")
"
```

**진단 결과별 조치**:

| 진단 결과 | 의미 | 조치 |
|----------|------|------|
| Server ✅, Client ✅ | 완벽한 일치 | Production Mode 전환 가능 |
| Server ❌, Client ✅ | Generator 불일치 | 서버 generator를 클라이언트 것으로 교체 |
| Server ✅, Client ❌ | 클라이언트 오류 | 클라이언트 generator 업데이트 |
| Server ❌, Client ❌ | Delta 공식 오류 | delta(y,z) 계산 로직 점검 |

---

## 전환 전 체크리스트

### 1. Generator 일치 여부 확인

**필수 조건**: 클라이언트(센서)와 서버의 generator가 완벽히 일치해야 함

**확인 방법**:
```bash
# 1. 센서에서 generator dump 생성 (센서 코드에서 수행)
# crypto/debug_generators_client.json 파일 생성

# 2. 서버 시작 시 비교 활성화
export COMPARE_GENERATORS_ON_INIT=true
python3 main.py --host 0.0.0.0 --port 8085

# 3. 로그 확인
tail -f logs/server.log | grep "Generator Comparison"
```

**예상 결과**:
```
Generator Comparison: Server vs Client
====================================================================================================
G (generator): ✅ MATCH
H (blinding generator): ✅ MATCH
G_vec: ✅ ALL 32 ELEMENTS MATCH
H_vec: ✅ ALL 32 ELEMENTS MATCH
Summary:
  Total mismatches: 0
  ✅ All generators match perfectly!
====================================================================================================
```

**불일치 시 조치**:
- 센서와 서버가 동일한 generator 생성 알고리즘을 사용하는지 확인
- `STRICT_GENERATOR_FROM_FILE=true`로 설정하여 파일에서 로드 (임시 해결책)
- Generator 생성 코드 재검토 (seed, domain tag 일치 여부)

---

### 2. 메인 그룹 방정식 일치 여부 확인

**검증 항목**: `left == right` (t·G + tau_x·H == V·z² + delta(y,z)·G + T1·x + T2·x²)

**확인 방법**:
```bash
# Development Mode + Strict Math 모드로 테스트
export BULLETPROOF_DEV_MODE=true
export BULLETPROOF_STRICT_MATH_IN_DEV=true
python3 main.py --host 0.0.0.0 --port 8085
```

**로그 확인**:
```bash
# 성공 시:
# MATH verification: SUCCESS (DEV MODE + STRICT, equation match)

# 실패 시:
# MAIN EQUATION MISMATCH DETECTED - Detailed Diagnostic Report 출력
```

**불일치 시 디버깅**:
- 로그에서 `MAIN EQUATION MISMATCH DETECTED` 블록 확인
- Parameters Summary (y, z, x, delta, t, tau_x) 검토
- Generator mismatch가 가장 일반적인 원인
- Fiat-Shamir domain tag 일치 여부 확인

---

### 3. IPP (Inner Product Proof) 검증

**검증 항목**: L, R 포인트 파싱 및 재귀 검증

**확인 방법**:
```bash
tail -f logs/server.log | grep "Development mode: Round"
```

**예상 결과**:
```
Development mode: Round 0 - Valid EC points (petlib)
Development mode: Round 1 - Valid EC points (petlib)
Development mode: Round 2 - Valid EC points (petlib)
Development mode: Round 3 - Valid EC points (petlib)
Development mode: Round 4 - Valid EC points (petlib)
Development mode: 5/5 valid points (minimum: 2) - PASSED
```

**Round 0 에러 발생 시**:
- 센서의 L[0], R[0] 직렬화 형식 확인 (33바이트 압축 포인트인지)
- 첫 바이트가 0x02 또는 0x03인지 확인
- 로그에서 상세 진단 정보 확인 (hex length, bytes length, first byte)

---

### 4. Nonce Replay 방지 동작 확인

**검증 항목**: 동일 nonce 재전송 시 거부

**확인 방법**:
```bash
# 센서에서 동일한 증명을 두 번 전송
# 두 번째 요청이 "nonce_reuse" 에러로 거부되는지 확인
```

**예상 결과**:
```json
{
  "verified": false,
  "result": "fail",
  "reason": "nonce_reuse"
}
```

---

### 5. Request Size 및 Pydantic 검증

**검증 항목**: 요청 크기, 필수 필드, 스키마 일치

**자동 검증**: FastAPI Pydantic 모델이 자동으로 검증
- `sensor`, `nonce`, `commitment`, `bulletproof` 필드 필수
- 각 필드 타입 검증 (str, dict 등)

---

## 전환 절차

### Step 0: 진단 도구 실행 (Generator & Delta 검증)

**목적**: Production Mode 전환 전에 클라이언트와 서버의 generator 및 delta 계산이 완벽히 일치하는지 확인

```bash
# 1. 서버 generator 덤프
venv/bin/python3 -c "
from crypto.bulletproof_verifier import BulletproofVerifier
verifier = BulletproofVerifier(bit_length=32)
output = verifier.dump_generators_server('crypto/debug_generators_server.json')
print(f'✓ Server generators dumped to: {output}')
"

# 2. Generator 비교
venv/bin/python3 -c "
from crypto.bulletproof_verifier import BulletproofVerifier
match = BulletproofVerifier.compare_generators(
    'crypto/debug_generators_client.json',
    'crypto/debug_generators_server.json'
)
if match:
    print('✅ All generators match perfectly!')
    exit(0)
else:
    print('❌ Generator mismatch detected - check output above')
    exit(1)
"

# 3. 클라이언트 debug_proof 재현 검증 (예: DM-FT03)
venv/bin/python3 -c "
from crypto.bulletproof_verifier import BulletproofVerifier
import sys

verifier = BulletproofVerifier(bit_length=32)
result = verifier.verify_from_client_debug('crypto/debug_proof_DM-FT03_206794.json')

print(f\"Sensor: {result['sensor_id']}\")
print(f\"Server generators match: {result['server_generators_match']}\")
print(f\"Delta match: {result['delta_match']}\")
print(f\"Diagnosis: {result['diagnosis']}\")

if result['diagnosis'] == 'success':
    print('✅ Ready to proceed with Production Mode transition')
    sys.exit(0)
else:
    print('❌ Fix generator/delta mismatch before proceeding')
    sys.exit(1)
"
```

**판정 기준**:
- ✅ Generator comparison: ALL MATCH
- ✅ verify_from_client_debug: diagnosis='success'
- ✅ Delta calculation matches client

**불일치 시 조치**:
1. Generator 불일치:
   - 서버와 클라이언트 중 어느 쪽이 올바른 generator를 사용하는지 확인
   - 필요시 `STRICT_GENERATOR_FROM_FILE=true` 설정으로 클라이언트 generator 파일 로드
2. Delta 불일치:
   - `compare_delta_with_client()` 출력 확인
   - 공식 재검토: delta(y,z) = (z - z²) * Σy^i - z³ * Σ2^i

---

### Step 1: 장기 모니터링 (Development Mode)

```bash
# 1. Development Mode로 서버 시작
export BULLETPROOF_DEV_MODE=true
export VERIFY_MATH=true
export BP_DOMAIN=ICS_BULLETPROOF_VERIFIER_v1
venv/bin/python3 main.py --host 0.0.0.0 --port 8085 --workers 4

# 2. 모니터링 실행 (40개 요청 달성 시 자동 보고서)
venv/bin/python3 monitor_sensors.py

# 3. 목표: 40개 이상 요청, 95% 이상 성공률
```

**판정 기준**:
- ✅ 총 요청 40개 이상
- ✅ 성공률 95% 이상
- ✅ 심각한 이슈 없음 (수학 검증 실패, validation 오류, 구조적 이슈)
- ✅ Step 0의 진단 도구 결과: 모두 일치

**메트릭 확인**:
```bash
curl http://localhost:8085/api/v1/metrics/summary | jq '.summary.ready_for_production'
# 출력: true (40개 이상 요청 + 95% 성공률)
```

---

### Step 2: Strict Math 테스트

```bash
# Development Mode + Strict Math로 전환
export BULLETPROOF_DEV_MODE=true
export BULLETPROOF_STRICT_MATH_IN_DEV=true
export VERIFY_MATH=true
venv/bin/python3 main.py --host 0.0.0.0 --port 8085 --workers 4

# 10~20개 요청 테스트
# 메인 방정식 일치 여부 확인
```

**판정 기준**:
- ✅ 모든 요청에서 `equation_match: true`
- ✅ `MATH verification: SUCCESS (DEV MODE + STRICT, equation match)`
- ✅ math_verification_failed: 0

**로그 확인**:
```bash
tail -f logs/server.log | grep "MATH verification"
# 예상 출력: MATH verification: SUCCESS (DEV MODE + STRICT, equation match)
```

**메트릭 확인**:
```bash
curl http://localhost:8085/api/v1/metrics/summary | jq '.summary | {equation_match_ratio, math_verification_failed}'
# 예상 출력:
# {
#   "equation_match_ratio": 100.0,
#   "math_verification_failed": 0
# }
```

**실패 시 조치**:
1. Step 0으로 돌아가서 진단 도구 재실행
2. Generator 불일치 해결
3. Delta 계산 오류 수정
4. 센서 코드 재검토

---

### Step 3: Production Mode 소규모 테스트

```bash
# Production Mode로 전환 (⚠️  처음으로 완전 검증 활성화)
export BULLETPROOF_DEV_MODE=false
export VERIFY_MATH=true
export BP_DOMAIN=ICS_BULLETPROOF_VERIFIER_v1
python3 main.py --host 0.0.0.0 --port 8085 --workers 4

# 소규모 테스트: 10개 요청
```

**판정 기준**:
- ✅ 10/10 성공
- ✅ 평균 레이턴시 < 50ms
- ✅ 에러 없음

---

### Step 4: Production Mode 전체 운영

```bash
# 문제 없으면 전체 운영 시작
# 지속적인 모니터링 필수
python3 monitor_sensors.py
```

---

## Production Mode 동작 경로

### 검증 흐름

1. **요청 수신** (`POST /api/v1/verify/bulletproof`)
2. **Pydantic 검증** (스키마, 필수 필드)
3. **Nonce Replay 체크**
4. **Bulletproof 검증**:
   - A, S, T1, T2, tau_x, mu, t 파싱
   - Fiat-Shamir 챌린지 재생성 (y, z, x)
   - **메인 그룹 방정식 검증** (`left == right`)
     - ❌ 실패 시: HTTP 200, `verified: false`, `reason: "math_verification_failed"`
   - **Inner Product Argument 재귀 검증**
     - L, R 포인트 재귀 축약
     - 최종 방정식 확인
     - ❌ 실패 시: HTTP 200, `verified: false`
5. **응답 반환**:
   - 성공: `{"verified": true, "result": "ok", "processing_time_ms": ...}`
   - 실패: `{"verified": false, "result": "fail", "reason": "..."}`

### 실패 시 HTTP 응답

**Production Mode 메인 방정식 실패**:
```json
{
  "verified": false,
  "result": "fail",
  "reason": "math_verification_failed",
  "sensor": "DM-FT03",
  "processing_time_ms": 18.5
}
```

**HTTP 상태 코드**:
- 검증 실패 (메인 방정식): **200 OK** (정상 처리, 검증만 실패)
- 스키마 오류: **422 Unprocessable Entity**
- 서버 내부 오류: **500 Internal Server Error**

---

## 메트릭 모니터링

### GET /api/v1/metrics/summary

**추가된 필드** (Enhancement):
- `last_verification_equation_match_ratio`: 최근 요청의 방정식 일치 비율
- `dev_mode_strict_enabled`: Strict Dev Mode 활성화 여부
- `last_invalid_point_round`: 최근 IPP 포인트 파싱 에러 발생 라운드

**사용 예**:
```bash
curl http://localhost:8085/api/v1/metrics/summary | jq .
```

**Production Mode 전환 기준**:
```json
{
  "summary": {
    "total_requests": 40,
    "count_by_result": {"ok": 38, "fail": 2},
    "math_verification_failed": 0,
    "validation_errors": 0,
    "structural_issues": 0,
    "ready_for_production": true
  }
}
```

---

## 문제 해결 가이드

### 문제: "MAIN EQUATION MISMATCH DETECTED"

**원인**:
1. Generator 불일치 (가장 일반적)
2. Field reduction 차이
3. Endianness 문제
4. Fiat-Shamir domain tag 불일치

**해결**:
1. `COMPARE_GENERATORS_ON_INIT=true`로 generator 비교
2. 센서와 서버 generator 생성 코드 동기화
3. 필요 시 `STRICT_GENERATOR_FROM_FILE=true`로 파일 로드

---

### 문제: "Round 0 IPP point parsing failure"

**원인**:
- 센서가 Round 0에서 다른 직렬화 형식 사용

**해결**:
1. 로그에서 `L_val bytes length`, `R_val bytes length` 확인
2. 33바이트 압축 포인트 사용하는지 확인
3. 첫 바이트가 0x02 또는 0x03인지 확인

---

### 문제: 성공률 < 95%

**원인**:
- 일부 센서의 증명 형식 오류
- 네트워크 지연으로 인한 nonce 재사용
- 센서 코드 버그

**해결**:
1. `/api/v1/metrics/summary`에서 센서별 통계 확인
2. 실패한 센서의 로그 확인
3. 센서 코드 업데이트

---

## 환경변수 요약

| 환경변수                              | 기본값   | 설명                                      |
|---------------------------------------|----------|-------------------------------------------|
| `BULLETPROOF_DEV_MODE`                | `true`   | Development Mode 활성화                   |
| `VERIFY_MATH`                         | `true`   | 검증 수행 여부 (false면 무조건 통과)      |
| `BP_DOMAIN`                           | `ICS_BULLETPROOF_VERIFIER_v1` | Fiat-Shamir domain tag |
| `BULLETPROOF_STRICT_MATH_IN_DEV`      | `false`  | Dev Mode에서도 메인 방정식 검증 수행       |
| `STRICT_GENERATOR_FROM_FILE`          | `false`  | 파일에서 generator 로드                    |
| `GENERATOR_FILE_PATH`                 | `crypto/debug_generators_client.json` | Generator 파일 경로 |
| `COMPARE_GENERATORS_ON_INIT`          | `false`  | 서버 시작 시 generator 비교 수행           |

---

## 권장 전환 타임라인

| 단계        | 소요 시간 | 활동                                      |
|-------------|-----------|-------------------------------------------|
| Step 0      | 10-15분   | 진단 도구 실행 (generator/delta 검증)     |
| Step 1      | 1-2 시간  | Development Mode 장기 모니터링 (40+ 요청) |
| Step 2      | 30분      | Strict Math 테스트 (10-20 요청)           |
| Step 3      | 30분      | Production Mode 소규모 테스트 (10 요청)   |
| Step 4      | 진행 중   | Production Mode 전체 운영                 |

**총 예상 시간**: 2.5-3.5 시간

---

## 체크리스트 요약

### 사전 진단 (Step 0)
- [ ] 1. `dump_generators_server()` 실행 → 서버 generator JSON 생성
- [ ] 2. `compare_generators()` 실행 → 클라이언트/서버 generator 완전 일치 확인
- [ ] 3. `verify_from_client_debug()` 실행 → 클라이언트 debug_proof 재현 성공
- [ ] 4. Delta(y,z) 계산 일치 확인

### Development Mode 검증 (Step 1)
- [ ] 5. Development Mode 40+ 요청, 95%+ 성공률 달성
- [ ] 6. IPP 검증 로직에서 L/R 포인트 파싱 에러 없음
- [ ] 7. Replay cache (Nonce) 정상 동작
- [ ] 8. Request size limit, Pydantic 검증 통과

### Strict Math Mode 검증 (Step 2)
- [ ] 9. BULLETPROOF_STRICT_MATH_IN_DEV=true 모드로 10-20개 요청 테스트
- [ ] 10. 메인 그룹 방정식 left/right 100% 일치 확인 (equation_match_ratio: 100.0)
- [ ] 11. math_verification_failed: 0 확인

### Production Mode 전환 (Step 3-4)
- [ ] 12. Production Mode 소규모 테스트 (10 요청) 10/10 성공
- [ ] 13. 평균 레이턴시 < 50ms 확인
- [ ] 14. Production Mode 전체 운영 시작
- [ ] 15. 지속적인 모니터링 (`monitor_sensors.py`) 실행

### 추가 검증 항목
- [ ] 16. 로그 파일에서 에러/경고 없음 확인
- [ ] 17. 센서별 통계에서 모든 센서 95%+ 성공률
- [ ] 18. `/api/v1/metrics/summary`에서 `ready_for_production: true` 확인

---

## 실전 예제: 완전한 전환 워크플로우

이 섹션은 실제 Production Mode 전환을 수행하는 엔지니어를 위한 단계별 가이드입니다.

### 상황 설정

**현재 상태**:
- 서버가 Development Mode로 실행 중
- 클라이언트(센서)가 증명을 전송하지만 서버 로그에서 "left != right" 오류 발생
- 클라이언트는 자체 검증에서 성공 보고
- 클라이언트가 `crypto/debug_generators_client.json`, `crypto/debug_proof_DM-FT03_206794.json` 제공

**목표**: 서버를 Production Mode로 안전하게 전환하여 완전한 암호학적 검증 활성화

---

### Phase 0: 진단 도구로 근본 원인 파악 (10분)

```bash
# 작업 디렉토리로 이동
cd /home/woohyunchoi/ics-server-verifier

# 1️⃣ 서버 generator 덤프
venv/bin/python3 -c "
from crypto.bulletproof_verifier import BulletproofVerifier
verifier = BulletproofVerifier(bit_length=32)
output = verifier.dump_generators_server('crypto/debug_generators_server.json')
print(f'✓ Server generators dumped to: {output}')
"

# 2️⃣ Generator 비교
venv/bin/python3 -c "
from crypto.bulletproof_verifier import BulletproofVerifier
match = BulletproofVerifier.compare_generators(
    'crypto/debug_generators_client.json',
    'crypto/debug_generators_server.json'
)
print('Generator match result:', match)
"
```

**시나리오 A: Generator 일치**
```
Generator Comparison
====================================================================================================
...
Summary:
  Total mismatches: 0
  ✅ All generators match perfectly!
====================================================================================================
Generator match result: True
```

→ **다음 단계**: Delta 검증으로 이동

**시나리오 B: Generator 불일치**
```
Generator Comparison
====================================================================================================
G (generator): ❌ MISMATCH
  Client: 0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798
  Server: 0379be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798
...
Summary:
  Total mismatches: 3
  ❌ Generators do NOT match
====================================================================================================
Generator match result: False
```

→ **조치 필요**: 서버 generator를 클라이언트 것으로 교체하거나, 환경변수 설정으로 파일에서 로드:

```bash
# 방법 1: 환경변수로 클라이언트 generator 파일 사용
export STRICT_GENERATOR_FROM_FILE=true
export GENERATOR_FILE_PATH=crypto/debug_generators_client.json

# 방법 2: 서버 generator 생성 코드 수정 (장기 해결책)
# crypto/bulletproof_verifier.py의 generator 생성 로직을 클라이언트와 동일하게 수정
```

---

### 3️⃣ 클라이언트 debug_proof 재현 검증

```bash
venv/bin/python3 -c "
from crypto.bulletproof_verifier import BulletproofVerifier
import json

verifier = BulletproofVerifier(bit_length=32)

# DM-FT03 센서 증명 검증
result = verifier.verify_from_client_debug('crypto/debug_proof_DM-FT03_206794.json')

print('='*60)
print(f\"Sensor: {result['sensor_id']}\")
print(f\"Server generators match: {result['server_generators_match']}\")
print(f\"Client generators match: {result.get('client_generators_match', 'N/A')}\")
print(f\"Delta match: {result['delta_match']}\")
print(f\"Diagnosis: {result['diagnosis']}\")
print('='*60)

# 추가 센서가 있다면 반복
# result2 = verifier.verify_from_client_debug('crypto/debug_proof_DM-PIT01_943.json')
# ...
"
```

**예상 출력 (성공)**:
```
============================================================
Sensor: DM-FT03
Server generators match: True
Client generators match: True
Delta match: True
Diagnosis: success
============================================================
```

→ **결론**: 서버가 준비됨, Phase 1로 진행

**예상 출력 (실패)**:
```
============================================================
Sensor: DM-FT03
Server generators match: False
Client generators match: True
Delta match: True
Diagnosis: generator_mismatch
============================================================
```

→ **결론**: Generator 불일치 해결 후 재시도

---

### Phase 1: Development Mode 장기 모니터링 (1-2시간)

```bash
# 서버 재시작 (generator 설정 적용)
pkill -f "python.*main.py"
export BULLETPROOF_DEV_MODE=true
export VERIFY_MATH=true
export BP_DOMAIN=ICS_BULLETPROOF_VERIFIER_v1
export STRICT_GENERATOR_FROM_FILE=true  # 필요시
export GENERATOR_FILE_PATH=crypto/debug_generators_client.json  # 필요시
venv/bin/python3 main.py --host 0.0.0.0 --port 8085 --workers 4 > logs/server.log 2>&1 &

# 모니터링 시작
venv/bin/python3 monitor_sensors.py
```

**예상 출력** (40개 요청 도달 시):
```
🎉 Production Readiness Report
====================================================================================================
✅ READY FOR PRODUCTION MODE!

Summary:
  Total requests: 42
  Success rate: 97.62%

Checks:
  ✅ Request count >= 40
  ✅ Success rate >= 95.0%
  ✅ No critical issues detected

Next steps:
  1. Enable BULLETPROOF_STRICT_MATH_IN_DEV=true for 10-20 requests
  2. Verify equation_match_ratio = 100%
  3. Switch to BULLETPROOF_DEV_MODE=false (Production Mode)
====================================================================================================
```

→ **다음 단계**: Phase 2로 진행

---

### Phase 2: Strict Math Mode 테스트 (30분)

```bash
# 서버 재시작 (Strict Math 활성화)
pkill -f "python.*main.py"
export BULLETPROOF_DEV_MODE=true
export BULLETPROOF_STRICT_MATH_IN_DEV=true  # 🔥 추가
export VERIFY_MATH=true
export BP_DOMAIN=ICS_BULLETPROOF_VERIFIER_v1
export STRICT_GENERATOR_FROM_FILE=true  # Phase 0에서 필요했다면
export GENERATOR_FILE_PATH=crypto/debug_generators_client.json  # Phase 0에서 필요했다면
venv/bin/python3 main.py --host 0.0.0.0 --port 8085 --workers 4 > logs/server.log 2>&1 &

# 로그 모니터링 (실시간)
tail -f logs/server.log | grep "MATH verification"
```

**예상 로그**:
```
MATH verification: SUCCESS (DEV MODE + STRICT, equation match)
MATH verification: SUCCESS (DEV MODE + STRICT, equation match)
MATH verification: SUCCESS (DEV MODE + STRICT, equation match)
...
```

**메트릭 확인** (10-20개 요청 후):
```bash
curl -s http://localhost:8085/api/v1/metrics/summary | jq '.summary | {
  total_requests,
  equation_match_ratio,
  math_verification_failed,
  ready_for_production
}'
```

**예상 출력**:
```json
{
  "total_requests": 15,
  "equation_match_ratio": 100.0,
  "math_verification_failed": 0,
  "ready_for_production": false
}
```

→ **판정**: equation_match_ratio = 100%, math_verification_failed = 0 → ✅ 통과, Phase 3로 진행

**만약 실패 (equation_match_ratio < 100%)**:
```json
{
  "total_requests": 15,
  "equation_match_ratio": 73.33,
  "math_verification_failed": 4,
  "ready_for_production": false
}
```

→ **조치**: Phase 0으로 돌아가서 generator/delta 재검증

---

### Phase 3: Production Mode 소규모 테스트 (30분)

```bash
# 서버 재시작 (Production Mode 활성화) 🚀
pkill -f "python.*main.py"
export BULLETPROOF_DEV_MODE=false  # 🔥 Production Mode
export VERIFY_MATH=true
export BP_DOMAIN=ICS_BULLETPROOF_VERIFIER_v1
export STRICT_GENERATOR_FROM_FILE=true  # Phase 0에서 필요했다면
export GENERATOR_FILE_PATH=crypto/debug_generators_client.json  # Phase 0에서 필요했다면
venv/bin/python3 main.py --host 0.0.0.0 --port 8085 --workers 4 > logs/server.log 2>&1 &

# 소규모 테스트 모니터링 (10개 요청)
tail -f logs/server.log | grep -E "(Verification result|MATH verification|Processing time)"
```

**예상 로그**:
```
Verification result: PASSED
Processing time: 28.4ms
MATH verification: SUCCESS (PRODUCTION MODE, full cryptographic verification)

Verification result: PASSED
Processing time: 31.2ms
MATH verification: SUCCESS (PRODUCTION MODE, full cryptographic verification)
...
```

**메트릭 확인** (10개 요청 후):
```bash
curl -s http://localhost:8085/api/v1/metrics/summary | jq '.summary | {
  total_requests,
  count_by_result,
  math_verification_failed,
  avg_latency_ms,
  ready_for_production
}'
```

**예상 출력**:
```json
{
  "total_requests": 10,
  "count_by_result": {
    "ok": 10,
    "fail": 0
  },
  "math_verification_failed": 0,
  "avg_latency_ms": 29.8,
  "ready_for_production": false
}
```

→ **판정**: 10/10 성공, 평균 레이턴시 < 50ms → ✅ 통과, Phase 4로 진행

---

### Phase 4: Production Mode 전체 운영 (진행 중)

```bash
# 서버는 그대로 유지 (Production Mode)
# 지속적인 모니터링 시작
venv/bin/python3 monitor_sensors.py
```

**정기 점검**:
```bash
# 매시간 메트릭 확인
curl -s http://localhost:8085/api/v1/metrics/summary | jq '.summary | {
  total_requests,
  count_by_result,
  math_verification_failed,
  validation_errors,
  structural_issues
}'

# 센서별 성공률 확인
curl -s http://localhost:8085/api/v1/metrics/summary | jq '.sensors |
  to_entries |
  map({sensor: .key, success_rate: .value.success_rate})'
```

**롤백 기준** (문제 발생 시):
```bash
# 만약 성공률이 80% 이하로 떨어지면
# Development Mode로 롤백
pkill -f "python.*main.py"
export BULLETPROOF_DEV_MODE=true
venv/bin/python3 main.py --host 0.0.0.0 --port 8085 --workers 4 > logs/server.log 2>&1 &

# Phase 0부터 재진단
```

---

### 전환 완료 확인

```bash
# 최종 상태 확인
echo "=== Server Mode ==="
curl -s http://localhost:8085/api/v1/metrics/summary | jq '.server_mode'

echo "=== Production Readiness ==="
curl -s http://localhost:8085/api/v1/metrics/summary | jq '.summary.ready_for_production'

echo "=== Last 5 Events ==="
curl -s http://localhost:8085/api/v1/metrics/summary | jq '.last_events[:5]'
```

**예상 출력**:
```json
=== Server Mode ===
{
  "mode": "PRODUCTION",
  "description": "Full cryptographic verification",
  "bulletproof_dev_mode": false,
  "strict_math_in_dev": false
}

=== Production Readiness ===
true

=== Last 5 Events ===
[
  {
    "timestamp": 1234567890.123,
    "mode": "ZK_ONLY",
    "result": "ok",
    "reason": null,
    "latency_ms": 28.4,
    "sensor_id": "DM-FT03",
    "nonce": "abc123..."
  },
  ...
]
```

→ **🎉 Production Mode 전환 완료!**

---

## 연락처

문제 발생 시:
- 로그 파일: `logs/server.log`, `logs/server_startup.log`
- 메트릭 API: `GET /api/v1/metrics/summary`
- 대시보드: `http://localhost:8085/dashboard`
