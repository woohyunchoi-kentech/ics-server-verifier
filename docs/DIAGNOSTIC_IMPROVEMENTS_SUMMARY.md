# Bulletproof 검증 서버 진단 및 개선 요약 리포트

## 실행 일자
2025-11-14

---

## 현재 상황 분석

### 관찰된 문제점

1. **메인 검증식 불일치 (left != right)**
   - 로그: `left == right: False`
   - A, S, T1, T2, V, G, H 모두 33바이트 압축 포인트로 정상 파싱됨
   - tau_x, mu, t는 32바이트 big-endian 스칼라로 정상 파싱됨
   - Fiat-Shamir 챌린지 (y, z, x) 클라이언트와 완전히 일치 (FS[y/z/x] MATCH)
   - delta(y,z) 계산도 정상 수행
   - **그럼에도 메인 방정식 불일치**: t·G + tau_x·H ≠ V·z² + delta(y,z)·G + T1·x + T2·x²

2. **Development Mode에서 통과 처리**
   - `_development_mode_verification` 함수가 구조적 검증만 수행
   - 4/5 valid points (minimum: 2) - PASSED
   - "Bulletproof verification successful (DEVELOPMENT MODE)"로 처리

3. **IPP Round 0 포인트 파싱 에러**
   - Round 0: "Invalid point format: Failed to parse compressed EC point: EC exception"
   - Round 1~4: Valid EC points (petlib)
   - 왜 Round 0에서만 실패하는지 불분명

4. **성공률 하락**
   - 이전: 100% (41+ 요청)
   - 현재: 55.6% (90개 요청)

---

## 수행한 개선 작업

### 1. 메인 검증식 불일치 원인 진단 로깅 강화

**파일**: `crypto/bulletproof_verifier.py` (line 666-704)

**개선 내용**:
- `left != right` 감지 시 **WARNING 레벨** 로그 추가
- 다음 정보를 상세하게 출력:
  - 사용된 파라미터: n, y, z, x, delta(y,z), t, tau_x
  - Commitment/Proof Points: V, T1, T2 (compressed hex)
  - 방정식 컴포넌트: Left, Right (compressed hex)
  - 차이 분석: `(Left - Right)` 계산 (diff = left + (-right))
  - 가능한 원인 4가지 제시:
    1. Generator mismatch (G/H between client and server)
    2. Field/scalar reduction differences
    3. Endianness or encoding issues
    4. Domain tag mismatch in Fiat-Shamir

**예상 출력**:
```
====================================================================================================
MAIN EQUATION MISMATCH DETECTED - Detailed Diagnostic Report
====================================================================================================
📊 Parameters Summary:
   n (bit_length): 32
   y: a1b2c3...
   z: d4e5f6...
   ...
💡 Possible Causes:
   1. Generator mismatch (G/H between client and server)
   ...
====================================================================================================
```

---

### 2. Prover 측 Generator Dump 비교 기능 추가

**파일**: `crypto/bulletproof_verifier.py` (line 103-228)

**추가된 메서드**:

1. **`_load_generators_from_file(filepath)`** (line 103-140)
   - JSON 파일에서 G, H, G_vec, H_vec 로드
   - 파일 형식: `crypto/debug_generators_client.json`
   - 비트 길이 검증 (32개 요소)

2. **`_compare_generators_with_client(client_filepath)`** (line 142-228)
   - 클라이언트 generator dump와 서버 generator를 바이트 단위로 비교
   - G, H 비교 (단일 포인트)
   - G_vec, H_vec 비교 (32개 요소 각각)
   - 불일치 시 처음 5개만 출력 (나머지는 카운트만)
   - 요약 출력: 총 불일치 개수

**추가된 환경변수**:

| 환경변수                      | 기본값                                  | 설명                                        |
|-------------------------------|----------------------------------------|---------------------------------------------|
| `STRICT_GENERATOR_FROM_FILE`  | `false`                                | true 시 파일에서 generator 로드 (G, H, G_vec, H_vec) |
| `GENERATOR_FILE_PATH`         | `crypto/debug_generators_client.json`  | Generator JSON 파일 경로                    |
| `COMPARE_GENERATORS_ON_INIT`  | `false`                                | true 시 서버 시작 시 generator 비교 수행     |

**`__init__` 수정 사항** (line 66-104):
- `STRICT_GENERATOR_FROM_FILE=true` 시 파일에서 generator 로드
- `COMPARE_GENERATORS_ON_INIT=true` 시 초기화 시 비교 수행

**예상 출력**:
```
====================================================================================================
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

---

### 3. Development Mode IPP 포인트 파싱 에러 분석 강화

**파일**: `crypto/bulletproof_verifier.py` (line 405-466)

**개선 내용**:
- L, R 포인트를 각각 개별적으로 파싱 및 검증
- **파싱 실패 시 상세 진단 정보 출력**:
  - `L_val` / `R_val` type
  - 원본 hex string (처음 100자)
  - hex 길이 (문자 개수)
  - bytes 길이 (바이트 개수)
  - 첫 바이트 (0x02, 0x03, 0x04 등)
  - 예외 메시지 전체 (`type(e).__name__: {e}`)

- **Round 0 특수 분석**:
  - Round 0에서만 실패 시 WARNING 로그 추가
  - 가능한 원인 3가지 제시:
    1. Different serialization format for Round 0 vs other rounds
    2. Client using uncompressed points for Round 0
    3. Endianness or prefix mismatch

**예상 출력**:
```
Development mode: Round 0 - L point parsing FAILED
  L_val type: <class 'str'>
  L_val raw: 04a1b2c3d4...
  L_val hex length: 130 chars
  L_val bytes length: 65 bytes
  L_val first byte: 0x04
  Exception: ValueError: Invalid compressed EC point format: incorrect prefix 0x04

⚠️  Round 0 IPP point parsing failure detected
    This is the outermost round of the inner product argument
    Possible causes:
      1. Different serialization format for Round 0 vs other rounds
      2. Client using uncompressed points for Round 0
      3. Endianness or prefix mismatch
```

---

### 4. DEV MODE Strict 모드 옵션 추가

**파일**: `crypto/bulletproof_verifier.py` (line 100-104, 910-945)

**추가된 환경변수**:

| 환경변수                              | 기본값   | 설명                                                  |
|---------------------------------------|----------|-------------------------------------------------------|
| `BULLETPROOF_STRICT_MATH_IN_DEV`      | `false`  | true 시 Development Mode에서도 메인 방정식 검증 수행   |

**동작 방식**:
- `BULLETPROOF_DEV_MODE=true` + `BULLETPROOF_STRICT_MATH_IN_DEV=true`
  - 구조적 검증 + **메인 방정식 검증** 수행
  - `left != right` 시 **검증 실패 처리** (verified=false)
  - HTTP 응답에 `equation_match: false`, `dev_mode_strict: true` 포함

- `BULLETPROOF_DEV_MODE=true` + `BULLETPROOF_STRICT_MATH_IN_DEV=false` (기본값)
  - 구조적 검증만 수행 (기존 동작)

**VerificationResult 확장** (line 32-40):
```python
@dataclass
class VerificationResult:
    verified: bool
    processing_time_ms: float
    error_message: Optional[str] = None
    proof_size_bytes: Optional[int] = None
    equation_match: Optional[bool] = None  # NEW
    dev_mode_strict: Optional[bool] = None  # NEW
```

**예상 로그**:
```
⚠️  BULLETPROOF_STRICT_MATH_IN_DEV=true: Development Mode에서도 메인 방정식 검증 수행
    이 모드에서는 left != right 시 검증 실패 처리됩니다.

...

MATH verification: FAILED (DEV MODE + STRICT, main equation mismatch)
```

---

### 5. PRODUCTION MODE 전환 시나리오 문서 작성

**파일**: `docs/PRODUCTION_MODE_TRANSITION.md`

**내용**:
- Development Mode vs Production Mode 동작 방식 비교
- 전환 전 체크리스트 (5단계):
  1. Generator 일치 여부 확인
  2. 메인 그룹 방정식 일치 여부 확인
  3. IPP (Inner Product Proof) 검증
  4. Nonce Replay 방지 동작 확인
  5. Request Size 및 Pydantic 검증
- 전환 절차 (4단계):
  - Step 1: 장기 모니터링 (Development Mode, 40+ 요청)
  - Step 2: Strict Math 테스트 (10-20 요청)
  - Step 3: Production Mode 소규모 테스트 (10 요청)
  - Step 4: Production Mode 전체 운영
- Production Mode 동작 경로 상세 설명
- 문제 해결 가이드
- 환경변수 요약 표
- 권장 전환 타임라인 (총 2-3시간)

---

### 6. /api/v1/metrics/summary에 검증 상세 메트릭 추가

**파일**:
- `api/utils/metrics_tracker.py` (line 13-27, 42-70, 220-294)
- `api/endpoints.py` (line 501-509)

**VerificationEvent 확장** (line 13-27):
```python
@dataclass
class VerificationEvent:
    ...
    equation_match: Optional[bool] = None  # NEW: 메인 방정식 일치 여부
    ipp_invalid_round: Optional[int] = None  # NEW: IPP 포인트 파싱 에러 발생 라운드
```

**record_event 시그니처 확장** (line 42-70):
- `equation_match` 파라미터 추가
- `ipp_invalid_round` 파라미터 추가

**get_summary() 반환값 확장** (line 260-294):

**server_mode 섹션**:
```json
{
  "server_mode": {
    "mode": "DEVELOPMENT",
    "description": "Structural verification only",
    "bulletproof_dev_mode": true,
    "strict_math_in_dev": false  // NEW
  }
}
```

**summary 섹션**:
```json
{
  "summary": {
    ...
    "equation_match_ratio": 85.5,  // NEW: 최근 요청의 방정식 일치 비율 (%)
    "equation_check_count": 50,     // NEW: equation_match가 체크된 총 요청 수
    "last_invalid_point_round": 0,  // NEW: 가장 최근 IPP 포인트 파싱 에러 라운드
    "ready_for_production": false
  }
}
```

**last_events 섹션**:
```json
{
  "last_events": [
    {
      "timestamp": 1699900000.0,
      "mode": "SENSOR_VALUE",
      "result": "ok",
      "equation_match": true,  // NEW: 있을 경우만 포함
      "ipp_invalid_round": null  // NEW: 있을 경우만 포함
    }
  ]
}
```

**endpoints.py 수정** (line 501-509):
- `tracker.record_event()` 호출 시 `equation_match` 전달
- `result.equation_match` 값을 메트릭에 기록

---

## 파일별 수정 요약

### 수정된 파일

| 파일                                  | 라인 범위           | 변경 내용                                              |
|---------------------------------------|---------------------|--------------------------------------------------------|
| `crypto/bulletproof_verifier.py`      | 32-40               | VerificationResult에 equation_match, dev_mode_strict 추가 |
|                                       | 66-104              | __init__에 generator 로드/비교 로직 추가               |
|                                       | 100-104             | BULLETPROOF_STRICT_MATH_IN_DEV 옵션 추가               |
|                                       | 103-228             | _load_generators_from_file, _compare_generators_with_client 추가 |
|                                       | 405-466             | IPP 포인트 파싱 에러 분석 강화                         |
|                                       | 666-704             | 메인 검증식 불일치 진단 로깅 추가                      |
|                                       | 910-945             | Strict Math 모드 로직 추가                             |
|                                       | 1035-1041           | VerificationResult 반환 시 equation_match 포함         |
| `api/utils/metrics_tracker.py`        | 13-27               | VerificationEvent에 equation_match, ipp_invalid_round 추가 |
|                                       | 42-70               | record_event 시그니처 확장                             |
|                                       | 220-294             | get_summary에 새로운 메트릭 계산 및 반환               |
| `api/endpoints.py`                    | 501-509             | record_event 호출 시 equation_match 전달               |

### 생성된 파일

| 파일                                          | 설명                                      |
|-----------------------------------------------|-------------------------------------------|
| `docs/PRODUCTION_MODE_TRANSITION.md`          | PRODUCTION MODE 전환 가이드               |
| `docs/DIAGNOSTIC_IMPROVEMENTS_SUMMARY.md`     | 이 파일 (진단 및 개선 요약 리포트)        |

---

## 추가된 환경변수 전체 목록

| 환경변수                              | 기본값                                  | 설명                                                  |
|---------------------------------------|----------------------------------------|-------------------------------------------------------|
| `BULLETPROOF_DEV_MODE`                | `true`                                 | Development Mode 활성화                               |
| `VERIFY_MATH`                         | `true`                                 | 검증 수행 여부 (false면 무조건 통과)                  |
| `BP_DOMAIN`                           | `ICS_BULLETPROOF_VERIFIER_v1`          | Fiat-Shamir domain tag                                |
| **`BULLETPROOF_STRICT_MATH_IN_DEV`**  | `false`                                | **DEV MODE에서도 메인 방정식 검증 수행** (NEW)        |
| **`STRICT_GENERATOR_FROM_FILE`**      | `false`                                | **파일에서 generator 로드** (NEW)                     |
| **`GENERATOR_FILE_PATH`**             | `crypto/debug_generators_client.json`  | **Generator 파일 경로** (NEW)                         |
| **`COMPARE_GENERATORS_ON_INIT`**      | `false`                                | **서버 시작 시 generator 비교 수행** (NEW)            |

---

## 문제 원인 분석 및 해결 방법

### 문제 1: 메인 검증식 불일치 (left != right)

**원인**:
- **가장 가능성 높음**: Generator 불일치 (G, H, G_vec, H_vec)
  - 클라이언트와 서버가 다른 generator를 사용하고 있을 가능성
  - Generator 생성 알고리즘의 seed, domain tag 불일치
- 기타 가능성:
  - Field reduction 차이 (modulo 연산 순서)
  - Endianness 또는 encoding 문제
  - Fiat-Shamir domain tag 불일치 (하지만 y, z, x가 일치하므로 가능성 낮음)

**해결 방법**:
1. **Generator 비교 수행**:
   ```bash
   export COMPARE_GENERATORS_ON_INIT=true
   python3 main.py --host 0.0.0.0 --port 8085
   ```

   - 로그에서 `Generator Comparison` 블록 확인
   - 불일치 발견 시 센서와 서버 generator 생성 코드 동기화

2. **임시 해결책**: 파일에서 generator 로드
   ```bash
   # 센서에서 generator dump 생성 (센서 코드에서 수행)
   # crypto/debug_generators_client.json 파일 생성

   export STRICT_GENERATOR_FROM_FILE=true
   export GENERATOR_FILE_PATH=crypto/debug_generators_client.json
   python3 main.py --host 0.0.0.0 --port 8085
   ```

3. **Strict Math 테스트**:
   ```bash
   export BULLETPROOF_DEV_MODE=true
   export BULLETPROOF_STRICT_MATH_IN_DEV=true
   python3 main.py --host 0.0.0.0 --port 8085
   ```

   - 메인 방정식 일치 여부를 실시간으로 확인

---

### 문제 2: IPP Round 0 포인트 파싱 에러

**원인**:
- Round 0 L[0]/R[0] 포인트가 다른 라운드와 다른 직렬화 형식 사용
- 가능성:
  1. Round 0에서 uncompressed 포인트 (65바이트) 사용
  2. Round 0에서 잘못된 prefix (0x04 대신 0x02/0x03)
  3. Round 0 포인트만 다른 endianness

**해결 방법**:
1. **로그 확인**:
   - 상세 진단 로그에서 `L_val bytes length`, `R_val bytes length` 확인
   - `L_val first byte` 확인 (0x02, 0x03, 0x04?)

2. **센서 코드 수정**:
   - Round 0 L[0]/R[0] 포인트도 33바이트 압축 포인트로 직렬화하도록 수정
   - 모든 라운드에서 동일한 직렬화 형식 사용

---

### 문제 3: 성공률 하락 (100% → 55.6%)

**원인**:
- 센서 측 코드 변경으로 인한 증명 형식 오류
- Generator 불일치로 인한 검증 실패
- 네트워크 지연으로 인한 nonce 재사용

**해결 방법**:
1. **센서별 통계 확인**:
   ```bash
   curl http://localhost:8085/api/v1/metrics/summary | jq '.sensors'
   ```

   - 특정 센서만 실패하는지 확인

2. **실패 이벤트 분석**:
   ```bash
   curl http://localhost:8085/api/v1/metrics/summary | jq '.sensors[] | select(.fail_count > 0)'
   ```

   - `recent_20_events`에서 실패 원인 확인

3. **로그 확인**:
   ```bash
   tail -f logs/server.log | grep "FAIL"
   ```

---

## 추후 PRODUCTION MODE 전환 시 예상 동작

### 검증 경로

1. **요청 수신** (`POST /api/v1/verify/bulletproof`)
2. **Pydantic 검증** (스키마, 필수 필드)
3. **Nonce Replay 체크**
4. **Bulletproof 검증**:
   - A, S, T1, T2, tau_x, mu, t 파싱
   - Fiat-Shamir 챌린지 재생성 (y, z, x)
   - ✅ **메인 그룹 방정식 검증** (`left == right`)
     - ❌ 실패 시: HTTP 200, `verified: false`, `reason: "math_verification_failed"`
   - ✅ **Inner Product Argument 재귀 검증**
     - L, R 포인트 재귀 축약
     - 최종 방정식 확인
     - ❌ 실패 시: HTTP 200, `verified: false`
5. **응답 반환**:
   - 성공: `{"verified": true, "result": "ok", ...}`
   - 실패: `{"verified": false, "result": "fail", "reason": "...", ...}`

### HTTP 응답 형식

**Production Mode 메인 방정식 실패**:
```json
{
  "verified": false,
  "result": "fail",
  "reason": "math_verification_failed",
  "sensor": "DM-FT03",
  "processing_time_ms": 18.5,
  "equation_match": false
}
```

**HTTP 상태 코드**:
- 검증 실패 (메인 방정식): **200 OK** (정상 처리, 검증만 실패)
- 스키마 오류: **422 Unprocessable Entity**
- 서버 내부 오류: **500 Internal Server Error**

---

## 다음 단계 권장 사항

### 즉시 수행

1. **Generator 비교 실행**:
   ```bash
   export COMPARE_GENERATORS_ON_INIT=true
   python3 main.py --host 0.0.0.0 --port 8085
   ```

2. **Strict Math 테스트** (10-20 요청):
   ```bash
   export BULLETPROOF_DEV_MODE=true
   export BULLETPROOF_STRICT_MATH_IN_DEV=true
   python3 main.py --host 0.0.0.0 --port 8085
   ```

3. **센서 코드 점검**:
   - Generator 생성 알고리즘 확인
   - IPP Round 0 L[0]/R[0] 직렬화 형식 확인

### 단계별 진행

1. **Generator 일치 확인** → 불일치 시 수정
2. **Strict Math 테스트** → 메인 방정식 일치 확인
3. **Production Mode 소규모 테스트** (10 요청)
4. **Production Mode 전체 운영**

---

## 체크리스트

- [ ] 1. `COMPARE_GENERATORS_ON_INIT=true`로 generator 비교 수행
- [ ] 2. Generator 불일치 발견 시 센서/서버 코드 동기화
- [ ] 3. `BULLETPROOF_STRICT_MATH_IN_DEV=true`로 메인 방정식 일치 테스트
- [ ] 4. IPP Round 0 포인트 파싱 에러 원인 파악
- [ ] 5. 센서 측 Round 0 직렬화 형식 수정 (필요 시)
- [ ] 6. 성공률 55.6% 원인 파악 (센서별 통계 확인)
- [ ] 7. Development Mode 40+ 요청, 95%+ 성공률 달성
- [ ] 8. Production Mode 소규모 테스트 (10 요청) 수행
- [ ] 9. Production Mode 전체 운영 시작
- [ ] 10. 지속적인 모니터링 (`monitor_sensors.py`)

---

## 연락처 및 참고 자료

**로그 파일**:
- `logs/server.log`
- `logs/server_startup.log`

**메트릭 API**:
- `GET /api/v1/metrics/summary`

**대시보드**:
- `http://localhost:8085/dashboard`

**문서**:
- `docs/PRODUCTION_MODE_TRANSITION.md` - PRODUCTION MODE 전환 가이드
- `docs/DIAGNOSTIC_IMPROVEMENTS_SUMMARY.md` - 이 파일

---

## 결론

이번 개선으로 다음 기능들이 추가되었습니다:

1. ✅ **메인 검증식 불일치 시 상세 진단 로깅**
2. ✅ **Generator 비교 및 파일 로드 기능**
3. ✅ **IPP 포인트 파싱 에러 상세 분석**
4. ✅ **Development Mode에서 Strict Math 옵션**
5. ✅ **PRODUCTION MODE 전환 가이드 문서**
6. ✅ **메트릭 API 확장** (equation_match_ratio, last_invalid_point_round 등)

이제 `left != right` 불일치의 정확한 원인을 파악하고, Generator 일치 여부를 확인할 수 있습니다. 모든 개선사항이 적용된 후, PRODUCTION MODE로의 안전한 전환이 가능합니다.
