# 최종 진단 리포트: ICS Bulletproof 검증 서버

**작성일**: 2025-11-14
**진단 환경**: BULLETPROOF_DEV_MODE=true, BULLETPROOF_STRICT_MATH_IN_DEV=true
**서버**: /home/woohyunchoi/ics-server-verifier
**클라이언트**: 192.168.0.9

---

## 1. 진단 작업 요약

### 수행한 작업
1. **✅ Strict Math 모드 테스트**: 실제 센서 트래픽으로 메인 방정식 검증
2. **✅ Generator 비교**: 클라이언트/서버 generator byte-by-byte 비교
3. **✅ verify_from_client_debug()**: 클라이언트 debug_proof JSON 재현 검증
4. **✅ Delta 계산 검증**: 클라이언트/서버 delta(y,z) 일치 여부 확인

---

## 2. 진단 결과: Generator 일치 여부

### 📊 Generator 비교 결과

**Generator (G, H)**: ✅ **완전 일치** (대소문자만 다름)
```
Client G: 0279BE667EF9DCBBAC55A06295CE870B... (대문자)
Server G: 0279be667ef9dcbbac55a06295ce870b... (소문자)
→ 실제 값 동일

Client H: 0385D37F1247E19D2C3D9596B03A1340... (대문자)
Server H: 0385d37f1247e19d2c3d9596b03a1340... (소문자)
→ 실제 값 동일
```

**G_vec, H_vec**: ✅ **완전 일치** (대소문자만 다름)
```
Client G_vec[0]: 0374E3100C59ADE8C3B8B6F2B00AFE7E...
Server G_vec[0]: 0374e3100c59ade8c3b8b6f2b00afe7e...
→ 실제 값 동일
```

**결론**: **Generator는 문제 없음. 서버와 클라이언트가 동일한 generator 사용.**

---

## 3. 진단 결과: Strict Math 모드 테스트

### 📊 실제 센서 트래픽 검증 (29개 요청)

**환경**:
- BULLETPROOF_DEV_MODE: true
- BULLETPROOF_STRICT_MATH_IN_DEV: true (메인 방정식 검증 활성화)

**결과**:
- ❌ **29/29 전부 실패** (성공률 0%)
- ❌ **Equation match ratio: 0.0%**
- ❌ **left != right** (모든 요청)

**샘플 로그**:
```
y: FBA85BE52776426D547F4B2F2D7DBDFEDAA48D7B906D84AFC3E7FE0EF15C8B7B ✅ MATCH (클라이언트/서버)
z: DBBED5A53753F44C472B861D1526AE7CF7C059B68AB7C9324CE9F8D3C06AD534 ✅ MATCH
x: E9791E77ACCE8DA1A6ED0A3C01CDABEC1814878275336C37759136E45BD5CEEA ✅ MATCH

delta_yz: 6EFECF92F70F0566CC73928B77C68373536683E66DD98CE6166E73F1C3DAC51A

left:  034c7d427666c2f12202e14e23a762883436fcad0220fd10277ce0fa2265b8cb08
right: 02d27367b103be299267fdfcaff888a0e6c22fdbdc0da761dca98c3be18501a9a4

left == right: ❌ FALSE
```

**주목할 점**:
- ✅ Fiat-Shamir 챌린지 (y, z, x) 완벽 일치
- ✅ Domain tag 일치: ICS_BULLETPROOF_VERIFIER_v1
- ❌ **메인 방정식 불일치** (left != right)

---

## 4. 진단 결과: 클라이언트 debug_proof 재현 검증

### 📊 verify_from_client_debug() 결과

#### DM-FT03 (crypto/debug_proof_DM-FT03_206794.json)
```
Server generators: ✅ MATCH
Delta match:       ✅ MATCH
Diagnosis:         ✅ SUCCESS

Left:  02951fadf030e1df76ece56d7813deaca85e2af5b15f1cd109b943564410d3d629
Right: 02951fadf030e1df76ece56d7813deaca85e2af5b15f1cd109b943564410d3d629
→ left == right: TRUE
```

#### DM-PIT01 (crypto/debug_proof_DM-PIT01_943.json)
```
Server generators: ✅ MATCH
Delta match:       ✅ MATCH
Diagnosis:         ✅ SUCCESS

Left:  035bf061a0b208aaf5c6ba5d3288671916e4d9a0fd475e36b9b5d5879069fef224
Right: 035bf061a0b208aaf5c6ba5d3288671916e4d9a0fd475e36b9b5d5879069fef224
→ left == right: TRUE
```

---

## 5. 🚨 **핵심 문제 발견: debug_proof vs 실제 트래픽 불일치**

### 📊 비교 분석

| 항목 | debug_proof_DM-FT03 | debug_proof_DM-PIT01 | 실제 센서 트래픽 (ALL) |
|------|---------------------|----------------------|----------------------|
| **A 값** | 0261B71B5FCB04F3... | 03F19FB14CC158F6... | 0368F80F288E58E1... |
| **Delta** | 258A5F719598F941... | D51C3AD9CBC3AB00... | 6EFECF92F70F0566... |
| **검증 결과** | ✅ SUCCESS | ✅ SUCCESS | ❌ FAIL (29/29) |

### 🔍 **결정적 증거**

**debug_proof 파일**:
- 각 센서마다 **다른 A 값** 사용 ✅ 정상
- 각 센서마다 **다른 delta 값** 사용 ✅ 정상
- 서버 검증: **성공** ✅

**실제 센서 트래픽**:
- **모든 요청이 동일한 A 값 사용** ❌ 비정상
- **모든 요청이 동일한 delta 값 사용** ❌ 비정상
- 서버 검증: **전부 실패** ❌

---

## 6. 근본 원인 분석

### 🎯 **원인: 실제 센서가 잘못된 증명을 재사용**

#### 증거 1: 동일한 A 값
```
실제 트래픽의 A (모든 요청):
  0368F80F288E58E1E42127C928AE9E5CA4EF9BC70AD754D5373FA6832D3D17B4FC

debug_proof_DM-FT03의 A:
  0261B71B5FCB04F3D46126667CB4EFD556AD796BB48E248616E29EA726E0A36F0C

debug_proof_DM-PIT01의 A:
  03F19FB14CC158F6C47992415B442AF32B0941963F6CC9355F5695C07BAE4D826F
```

**해석**:
- debug_proof는 각기 다른 A 사용 (정상)
- 실제 트래픽은 **모든 센서가 동일한 A 재사용** (비정상)

#### 증거 2: Fiat-Shamir 챌린지 일치
- y, z, x가 서버 계산과 완벽히 일치
- 이는 **A, S 값이 올바르게 전송**되었음을 의미
- 그런데 **메인 방정식 검증은 실패**

#### 증거 3: Generator 일치
- 서버와 클라이언트 generator 완전 동일
- G, H, G_vec, H_vec 모두 일치 (대소문자만 다름)

### 🔍 **추론**

1. **debug_proof 파일**: **과거에 저장된 올바른 증명**
   - 클라이언트 디버그 모드에서 생성
   - 서버가 성공적으로 검증

2. **실제 센서 트래픽**: **현재 잘못 생성된 증명**
   - 모든 센서가 동일한 증명 재사용
   - 서버가 left != right로 거부

### 💡 **가능한 시나리오**

#### 시나리오 A: 센서 코드 변경
- 실제 센서 코드가 업데이트되었지만
- **잘못된 generator 또는 파라미터**로 증명 생성

#### 시나리오 B: 증명 재사용
- 센서가 **한 번 생성한 증명을 계속 재사용**
- Nonce만 변경하고 증명은 재사용 (보안 위반!)

#### 시나리오 C: 직렬화 오류
- 센서 → 서버 전송 과정에서 데이터 변환 오류

---

## 7. Production Mode 전환 가능 여부 평가

### ⚠️  **평가 결과: 아직 전환 불가, 추가 수정 필요**

#### 판정 근거

**✅ 통과한 항목**:
1. Generator 일치 (G, H, G_vec, H_vec) ✅
2. Delta 계산 공식 일치 ✅
3. Fiat-Shamir 챌린지 일치 (y, z, x) ✅
4. Domain tag 일치 ✅
5. debug_proof 파일 재현 검증 성공 ✅

**❌ 실패한 항목**:
1. **실제 센서 트래픽 검증 성공률: 0%** (29/29 실패) ❌
2. **Equation match ratio: 0.0%** ❌
3. **모든 센서가 동일한 증명 재사용** ❌

### 📋 **전환 전 필수 조치**

#### 1. 센서 코드 점검 (최우선)
```
✓ 센서가 매번 새로운 증명을 생성하는지 확인
✓ 동일한 A 값을 재사용하지 않는지 확인
✓ Generator가 서버와 정확히 일치하는지 확인
```

#### 2. 실제 센서 증명 덤프 생성
```bash
# 센서에서 실행
# 현재 실행 중인 센서 코드로 debug_proof_CURRENT.json 생성
# 이를 서버로 전송하여 verify_from_client_debug() 테스트
```

#### 3. 센서-서버 Generator 동기화 재확인
```bash
# 센서 코드에서 generator 생성 방식 확인
# generator_scheme: HASHED_FROM_G_V1 vs deterministic_hash_based
# 실제로는 값이 일치하지만, 생성 방식 이름이 다름
```

#### 4. 증명 재사용 방지
```
✓ 센서가 매 요청마다 새로운 random값(alpha, rho, tau_1, tau_2) 사용
✓ A = g^alpha * h^rho가 매번 다른 값이 되도록 보장
```

---

## 8. 권장 조치 사항

### 즉시 조치 (Critical)

**1. 센서 코드 디버깅**
```
문제: 모든 센서 요청이 동일한 A 값 사용
원인: 증명 재사용 또는 random값 고정
해결: 센서 코드에서 alpha, rho 생성 로직 점검
```

**2. 실제 센서 디버그 모드 활성화**
```bash
# 센서에서 실행하여 현재 증명 덤프
python3 sensor_client.py --debug-mode --dump-proof
# → debug_proof_CURRENT_<sensor>_<timestamp>.json 생성
# 이를 서버로 전송하여 verify_from_client_debug() 테스트
```

**3. Generator 생성 코드 통일**
```
현재: 클라이언트 "HASHED_FROM_G_V1", 서버 "deterministic_hash_based"
권장: 둘 다 동일한 generator_scheme 이름 사용
실제 값은 일치하지만, 코드 가독성을 위해 통일
```

### 단기 조치 (High Priority)

**4. Nonce Replay Cache 강화**
```
현재: Nonce만 체크
권장: Nonce + A 값 조합으로 체크
→ 동일한 A를 가진 증명 재사용 방지
```

**5. 센서별 증명 통계 모니터링**
```python
# 각 센서의 A 값 히스토리 추적
# 동일한 A가 재사용되는지 감지
if len(set(sensor_A_history)) < len(sensor_A_history) * 0.9:
    alert("Sensor {} is reusing proofs!".format(sensor_id))
```

### 장기 조치 (Medium Priority)

**6. Development Mode → Production Mode 전환 준비**
```
1. 센서 증명 재사용 문제 해결 후
2. Strict Math 모드에서 40+ 요청, 95%+ 성공률 달성
3. equation_match_ratio = 100% 확인
4. Production Mode (BULLETPROOF_DEV_MODE=false) 소규모 테스트
5. 전체 운영 전환
```

---

## 9. 최종 요약

### 🎯 **진단 결론**

**Generator**: ✅ 완벽히 일치 (문제 없음)
**Delta 계산**: ✅ 완벽히 일치 (문제 없음)
**debug_proof 검증**: ✅ 성공 (과거 증명은 올바름)
**실제 센서 트래픽**: ❌ **전부 실패 (현재 증명이 잘못됨)**

### 🚨 **근본 원인**

**실제 센서가 동일한 증명을 재사용하고 있으며, 이 증명이 올바르지 않음**
- 모든 요청이 동일한 A 값 사용 (A = 0368F80F288E58E1...)
- 모든 요청이 동일한 delta 값 사용 (delta = 6EFECF92F70F0566...)
- Fiat-Shamir 챌린지는 일치하지만 메인 방정식 검증 실패

### ✅ **해결 방법**

1. **센서 코드 점검**: alpha, rho 생성이 매번 random인지 확인
2. **증명 재생성**: 센서가 매 요청마다 새로운 증명 생성하도록 수정
3. **Generator 확인**: 센서 코드의 generator가 서버와 정확히 일치하는지 재확인
4. **실제 증명 덤프**: 현재 센서 코드로 debug_proof 생성하여 서버 테스트

### 📊 **Production Mode 전환 기준**

**현재 상태**: ⛔ **전환 불가**
- 실제 트래픽 성공률: 0% (목표: 95%+)
- Equation match ratio: 0.0% (목표: 100%)

**전환 가능 조건**:
```
✓ 센서 증명 재사용 문제 해결
✓ Strict Math 모드에서 40+ 요청
✓ 성공률 95% 이상
✓ equation_match_ratio = 100%
✓ No math_verification_failed
```

---

## 10. 참고 자료

### 관련 파일
- **서버 코드**: `/home/woohyunchoi/ics-server-verifier/crypto/bulletproof_verifier.py`
- **로그 파일**: `/home/woohyunchoi/ics-server-verifier/logs/server_strict.log`
- **문서**: `/home/woohyunchoi/ics-server-verifier/docs/PRODUCTION_MODE_TRANSITION.md`

### 생성된 파일
- `crypto/debug_generators_server.json` - 서버 generator 덤프
- `crypto/debug_generators_client.json` - 클라이언트 generator (다운로드됨)
- `crypto/debug_proof_DM-FT03_206794.json` - 과거 DM-FT03 증명 (검증 성공)
- `crypto/debug_proof_DM-PIT01_943.json` - 과거 DM-PIT01 증명 (검증 성공)

### 메트릭 API
```bash
curl http://localhost:8085/api/v1/metrics/summary | jq '.'
```

---

**문의**: 추가 지원이 필요하면 이 리포트를 참조하여 문의하세요.
