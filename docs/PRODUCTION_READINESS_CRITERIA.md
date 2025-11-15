# Production Mode 전환 기준 (합의 문서)

**작성일**: 2025-11-14
**버전**: 1.0
**대상**: ICS Bulletproof 검증 서버

---

## 개요

Development/STRICT Mode에서 Production Mode로 전환하기 위한 **최소 기준**을 정의합니다.
센서 측 버그 수정 후, 이 기준을 모두 충족해야 안전하게 Production Mode로 전환할 수 있습니다.

---

## 1. STRICT Math 모드 기준

### 필수 조건

**환경 설정**:
```bash
BULLETPROOF_DEV_MODE=true
BULLETPROOF_STRICT_MATH_IN_DEV=true
VERIFY_MATH=true
BP_DOMAIN=ICS_BULLETPROOF_VERIFIER_v1
```

### 기준 지표

| 지표 | 기준값 | 측정 방법 |
|------|--------|----------|
| **equation_match_ratio** | **100.0%** | `/api/v1/metrics/summary`의 `summary.equation_match_ratio` |
| **math_verification_failed** | **0건** | `/api/v1/metrics/summary`의 `summary.math_verification_failed` |
| **equation_check_count** | **≥ 40건** | STRICT 모드에서 equation 검증을 수행한 총 건수 |
| **last_invalid_point_round** | **null** | IPP 포인트 파싱 에러가 없어야 함 |

### 검증 방법

```bash
# 1회 조회
python3 monitor_strict_mode.py

# 연속 모니터링 (30초마다)
python3 monitor_strict_mode.py --continuous --interval 30
```

**예상 출력 (통과)**:
```
🚦 Production Mode 전환 준비:
   Overall: ✅ READY
   Checks:
      Strict mode enabled: ✅
      Min 40 requests: ✅ (42/40)
      Success rate ≥95%: ✅ (100.0%)
      Equation match = 100%: ✅ (100.0%)
      No math failures: ✅ (0)

🎉 Production Mode 전환 가능!
```

---

## 2. 실제 센서 트래픽 기준

### 필수 조건

**센서 요청 프로토콜**:
- 매 요청마다 **새로운 증명 생성** (A, delta가 요청마다 다름)
- Nonce 재사용 금지
- 올바른 Generator 사용 (서버와 일치)

### 기준 지표

| 지표 | 기준값 | 측정 방법 |
|------|--------|----------|
| **최소 요청 수** | **연속 40건 이상** | 동일 센서 ID 기준 |
| **성공률** | **≥ 95.0%** | `(ok / total) * 100` |
| **A 값 고유성** | **≥ 90%** | 고유한 A 값 / 총 요청 수 |
| **Delta 값 고유성** | **≥ 90%** | 고유한 delta 값 / 총 요청 수 |

### 검증 방법

```bash
# A/delta 재사용 패턴 분석
python3 analyze_proof_reuse.py --log logs/server_strict.log --max-entries 100

# JSON 내보내기
python3 analyze_proof_reuse.py --export
```

**예상 출력 (통과)**:
```
📊 A 값 고유성:
   고유한 A 값 개수: 38
   총 요청 개수: 40
   재사용 비율: 5.0%

📊 Delta 값 고유성:
   고유한 delta 값 개수: 37
   총 요청 개수: 40
   재사용 비율: 7.5%

🚨 재사용 패턴 판정:
   ✅ 정상: A와 delta가 요청마다 다름
      A 고유성: 38/40 (95.0%)
      Delta 고유성: 37/40 (92.5%)
```

**예상 출력 (실패)**:
```
🚨 재사용 패턴 판정:
   ❌ 증명 재사용 감지! (A 고유성: 1/29 = 3.4%)
      → 센서 코드에서 alpha, rho가 매번 새로 생성되는지 확인 필요
```

---

## 3. Generator / 프로토콜 버전 일치

### 필수 조건

**프로토콜 버전 일치**:
```json
{
  "protocol_version": "ICS-BULLETPROOF-V1",
  "generator_scheme": "HASHED_FROM_G_V1",
  "delta_scheme": "BULLETPROOF_PAPER_STANDARD",
  "domain": "ICS_BULLETPROOF_VERIFIER_v1"
}
```

### 기준 지표

| 항목 | 기준 | 검증 방법 |
|------|------|----------|
| **G (generator)** | 클라이언트/서버 **완전 일치** | `compare_generators()` |
| **H (blinding generator)** | 클라이언트/서버 **완전 일치** | `compare_generators()` |
| **G_vec[0-31]** | 클라이언트/서버 **완전 일치** | `compare_generators()` |
| **H_vec[0-31]** | 클라이언트/서버 **완전 일치** | `compare_generators()` |
| **Delta 공식** | **Bulletproof paper Section 4.2 표준** | `compare_delta_with_client()` |

### 검증 방법

```python
# Generator 비교
from crypto.bulletproof_verifier import BulletproofVerifier

match = BulletproofVerifier.compare_generators(
    client_path="crypto/debug_generators_client.json",
    server_path="crypto/debug_generators_server.json"
)

# 기대 결과
# Total mismatches: 0
# ✅ All generators match perfectly!
```

**Delta 공식 검증**:
```
delta(y,z) = (z - z²) * Σ_{i=0..n-1} y^i - z³ * Σ_{i=0..n-1} 2^i

클라이언트와 서버가 동일한 y, z에 대해 동일한 delta를 계산해야 함
```

---

## 4. 센서별 개별 기준

### 각 센서마다 독립적으로 평가

**센서 목록**:
- DM-FT03 (Flow Transmitter 03)
- DM-PIT01 (Pressure Indicator Transmitter 01)
- (추가 센서...)

### 센서별 기준

각 센서는 **독립적으로** 다음 기준을 만족해야 합니다:

| 지표 | 기준값 |
|------|--------|
| 총 요청 수 | ≥ 20건 |
| 성공률 | ≥ 95% |
| Math verification failed | 0건 |
| A 값 고유성 | ≥ 90% |
| Nonce 재사용 | 0건 |

### 검증 방법

```bash
# 메트릭 API에서 센서별 통계 확인
curl http://localhost:8085/api/v1/metrics/summary | jq '.sensors'
```

**예상 출력 (통과)**:
```json
{
  "DM-FT03": {
    "total_requests": 25,
    "success_rate": 96.0,
    "math_verification_failed": 0,
    "nonce_reuse": 0
  },
  "DM-PIT01": {
    "total_requests": 22,
    "success_rate": 95.5,
    "math_verification_failed": 0,
    "nonce_reuse": 0
  }
}
```

---

## 5. 전환 전 최종 체크리스트

### Phase 0: 사전 진단 (필수)

- [ ] 서버 generator 덤프 완료 (`crypto/debug_generators_server.json`)
- [ ] 클라이언트 generator와 비교 → 완전 일치 확인
- [ ] 클라이언트 debug_proof 재현 검증 → 성공 확인
- [ ] Delta 계산 공식 일치 확인

### Phase 1: STRICT Math 모드 검증

- [ ] `BULLETPROOF_STRICT_MATH_IN_DEV=true` 활성화
- [ ] 40+ 건의 연속 요청 처리
- [ ] `equation_match_ratio = 100%` 달성
- [ ] `math_verification_failed = 0` 확인
- [ ] 모든 센서가 ≥95% 성공률 달성

### Phase 2: 증명 재사용 검증

- [ ] `analyze_proof_reuse.py` 실행
- [ ] A 값 고유성 ≥ 90% 확인
- [ ] Delta 값 고유성 ≥ 90% 확인
- [ ] 센서별 증명 재사용 0% 확인

### Phase 3: 프로토콜 버전 검증

- [ ] `protocol_version = "ICS-BULLETPROOF-V1"` 일치
- [ ] `generator_scheme` 동일 (또는 값만 일치)
- [ ] `delta_scheme = "BULLETPROOF_PAPER_STANDARD"` 일치
- [ ] `domain = "ICS_BULLETPROOF_VERIFIER_v1"` 일치

### Phase 4: Production Mode 소규모 테스트

- [ ] `BULLETPROOF_DEV_MODE=false` 전환
- [ ] 10건의 연속 요청 처리
- [ ] 10/10 성공 확인
- [ ] 평균 레이턴시 < 50ms 확인
- [ ] 에러 로그 없음 확인

---

## 6. 전환 불가 조건 (블로커)

다음 중 **하나라도 해당되면 전환 불가**:

### 🚫 즉시 블로커

- ❌ `equation_match_ratio < 100%` (단 1건이라도 불일치)
- ❌ `math_verification_failed > 0` (수학 검증 실패가 있음)
- ❌ A 값 재사용률 > 10% (증명 재사용 감지)
- ❌ Generator 불일치 (G, H, G_vec, H_vec 중 1개라도 다름)
- ❌ Nonce 재사용 감지

### ⚠️  경고 (조건부 블로커)

- ⚠️  총 요청 수 < 40건 (충분한 샘플링 필요)
- ⚠️  성공률 < 95% (안정성 부족)
- ⚠️  특정 센서만 성공률 낮음 (센서별 점검 필요)
- ⚠️  IPP 포인트 파싱 에러 발생 (`last_invalid_point_round != null`)

---

## 7. 전환 후 모니터링 계획

### Production Mode 전환 직후

**첫 1시간**:
- 매 10분마다 메트릭 확인
- 에러 로그 실시간 모니터링
- 성공률 실시간 추적

**첫 24시간**:
- 매 1시간마다 메트릭 확인
- 센서별 성공률 추적
- 레이턴시 모니터링

### 장기 모니터링 (1주일+)

**일일 점검**:
```bash
# 전날 통계 확인
python3 monitor_strict_mode.py

# A/delta 재사용 패턴 확인
python3 analyze_proof_reuse.py --max-entries 200
```

**주간 리뷰**:
- 센서별 성공률 트렌드
- Math verification failed 발생 여부
- 평균 레이턴시 변화
- 새로운 센서 추가 시 개별 검증

---

## 8. 롤백 기준

다음 상황에서는 **즉시 Development Mode로 롤백**:

### 자동 롤백 조건

- 🔴 성공률 < 80% (1시간 지속)
- 🔴 `math_verification_failed` 연속 5건 이상
- 🔴 모든 센서 동시 실패 (시스템 장애)
- 🔴 레이턴시 > 100ms (평균, 1시간 지속)

### 롤백 절차

```bash
# 1. 서버 종료
pkill -f "python.*main.py"

# 2. Development Mode로 재시작
export BULLETPROOF_DEV_MODE=true
export VERIFY_MATH=true
export BP_DOMAIN=ICS_BULLETPROOF_VERIFIER_v1
python3 main.py --host 0.0.0.0 --port 8085 --workers 4 > logs/server.log 2>&1 &

# 3. 로그 확인 및 원인 분석
tail -f logs/server.log
python3 analyze_proof_reuse.py
```

---

## 9. 예외 처리

### 센서 추가/제거

**새 센서 추가 시**:
- 새 센서만 별도로 Phase 0-4 검증 수행
- 기존 센서는 영향 없음
- 새 센서가 기준 통과 후 Production 투입

**센서 제거 시**:
- 메트릭에서 제외
- 전체 시스템 안정성에 영향 없음

### 프로토콜 버전 업그레이드

**버전 변경 시**:
- Phase 0부터 전체 재검증 필요
- 하위 호환성 보장 필수
- 점진적 롤아웃 (센서별 순차 업그레이드)

---

## 10. 책임 및 승인

### 전환 승인 프로세스

1. **서버 엔지니어**: 모든 기준 충족 확인
2. **센서 엔지니어**: 센서 코드 패치 완료 확인
3. **운영 담당자**: 전환 타이밍 조율
4. **최종 승인**: 위 3자 합의 후 전환 실행

### 문서 업데이트

- 전환 성공/실패 시 본 문서에 이력 기록
- 새로운 블로커 발견 시 문서 업데이트
- 기준 변경 시 버전 번호 증가 및 변경 이력 기록

---

## 11. 참고 자료

### 관련 문서
- `docs/PRODUCTION_MODE_TRANSITION.md` - 상세 전환 절차
- `docs/FINAL_DIAGNOSIS_REPORT.md` - 최종 진단 리포트

### 도구 및 스크립트
- `monitor_strict_mode.py` - STRICT 모드 모니터링
- `analyze_proof_reuse.py` - A/delta 재사용 패턴 분석
- `crypto/bulletproof_verifier.py` - Generator 비교 함수

### 메트릭 API
```bash
# 전체 메트릭
curl http://localhost:8085/api/v1/metrics/summary

# 센서별 통계
curl http://localhost:8085/api/v1/metrics/summary | jq '.sensors'

# Production 준비 상태
python3 monitor_strict_mode.py
```

---

**이 문서는 Production Mode 전환의 공식 기준입니다. 모든 조건을 충족한 후에만 전환하세요.**
