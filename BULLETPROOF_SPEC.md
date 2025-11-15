# Bulletproof Verifier 사양 문서

**버전**: v2.0
**날짜**: 2025-11-14
**목적**: 센서(Prover) 측에서 서버(Verifier)와 호환되는 Bulletproof 증명을 생성하기 위한 파라미터 및 알고리즘 사양

---

## 1. 도메인 파라미터 (Domain Parameters)

### 1.1 기본 설정

```python
DOMAIN_TAG = "ICS_BULLETPROOF_VERIFIER_v1"  # 도메인 분리 태그
RANGE_BITS = 32                              # 범위 비트 길이 (n)
CURVE = "secp256k1"                          # 타원곡선 (petlib EcGroup 714)
HASH_FUNCTION = "SHA256"                     # 해시 함수
POINT_ENCODING = "compressed"                # EC 포인트 인코딩 (33바이트)
```

### 1.2 생성원 (Generators)

#### Base Generator G
```python
# secp256k1 기본 생성원
G = EcGroup(714).generator()
# 결과: 0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798
```

#### Blinding Generator H
```python
# H = SHA256(G.export() || "bulletproof_h") * G
g_bytes = G.export()  # 33바이트 압축 형식
h_hash = SHA256(g_bytes + b"bulletproof_h").digest()
h_scalar = Bn.from_binary(h_hash) % group.order()
H = h_scalar * G
# 결과: 0385d37f1247e19d2c3d9596b03a134022c8786f88480a1ddea86055860ed97aba
```

#### Vector Generators G_vec (32개)
```python
G_vec = []
for i in range(32):
    seed = f"bulletproof_g_{i}".encode()
    hash_val = SHA256(seed).digest()
    scalar = Bn.from_binary(hash_val) % group.order()
    G_vec[i] = scalar * G
```

예시:
- `G_vec[0]` = SHA256(b"bulletproof_g_0") * G
- `G_vec[1]` = SHA256(b"bulletproof_g_1") * G
- ...
- `G_vec[31]` = SHA256(b"bulletproof_g_31") * G

#### Vector Generators H_vec (32개)
```python
H_vec = []
for i in range(32):
    seed = f"bulletproof_h_{i}".encode()
    hash_val = SHA256(seed).digest()
    scalar = Bn.from_binary(hash_val) % group.order()
    H_vec[i] = scalar * G
```

예시:
- `H_vec[0]` = SHA256(b"bulletproof_h_0") * G
- `H_vec[1]` = SHA256(b"bulletproof_h_1") * G
- ...
- `H_vec[31]` = SHA256(b"bulletproof_h_31") * G

---

## 2. Fiat-Shamir 챌린지 계산

### 2.1 챌린지 y

**입력**: A, S (EC 포인트)

**계산**:
```python
hasher = SHA256()
hasher.update(b"ICS_BULLETPROOF_VERIFIER_v1")  # 도메인 태그
hasher.update((32).to_bytes(4, 'big'))         # n (비트 길이, big-endian)
hasher.update(A.export())                      # A (33바이트 압축)
hasher.update(S.export())                      # S (33바이트 압축)
y_bytes = hasher.digest()                      # 32바이트
y = Bn.from_binary(y_bytes) % group.order()
```

**순서**: `domain || n || A || S`

### 2.2 챌린지 z

**입력**: A, S, y

**계산**:
```python
hasher = SHA256()
hasher.update(b"ICS_BULLETPROOF_VERIFIER_v1")
hasher.update((32).to_bytes(4, 'big'))
hasher.update(A.export())
hasher.update(S.export())
hasher.update(y.binary())                      # y (32바이트, big-endian)
z_bytes = hasher.digest()
z = Bn.from_binary(z_bytes) % group.order()
```

**순서**: `domain || n || A || S || y`

### 2.3 챌린지 x

**입력**: T1, T2, z

**계산**:
```python
hasher = SHA256()
hasher.update(b"ICS_BULLETPROOF_VERIFIER_v1")
hasher.update((32).to_bytes(4, 'big'))
hasher.update(T1.export())                     # T1 (33바이트 압축)
hasher.update(T2.export())                     # T2 (33바이트 압축)
hasher.update(z.binary())                      # z (32바이트, big-endian)
x_bytes = hasher.digest()
x = Bn.from_binary(x_bytes) % group.order()
```

**순서**: `domain || n || T1 || T2 || z`

### 2.4 중요 사항

1. **도메인 태그**: 반드시 `b"ICS_BULLETPROOF_VERIFIER_v1"` 사용
2. **비트 길이**: `(32).to_bytes(4, 'big')` - 4바이트 big-endian
3. **EC 포인트 인코딩**: `point.export()` - 33바이트 압축 형식 (0x02 또는 0x03 접두사)
4. **스칼라 인코딩**: `bn.binary()` - 32바이트 big-endian
5. **챌린지 순서**: **y → z → x** (표준 Bulletproof 순서)

---

## 3. 메인 검증 방정식 (Main Verification Equation)

### 3.1 delta(y,z) 계산

Bulletproof 논문(2017, Bünz et al.)의 표준 공식:

```
delta(y,z) = (z - z²) * <1^n, y^n> - z³ * <1^n, 2^n>
```

**Python 구현**:
```python
n = 32

# <1^n, y^n> = sum(y^i for i in 0..31)
y_powers_sum = Bn(0)
for i in range(n):
    y_power_i = pow(y, i, group.order())
    y_powers_sum = (y_powers_sum + y_power_i) % group.order()

# <1^n, 2^n> = sum(2^i for i in 0..31)
two_powers_sum = Bn(0)
for i in range(n):
    two_power_i = pow(Bn(2), i, group.order())
    two_powers_sum = (two_powers_sum + two_power_i) % group.order()

# delta(y,z) = (z - z²) * y_powers_sum - z³ * two_powers_sum
z_minus_z2 = (z - (z * z)) % group.order()
z_cubed = pow(z, 3, group.order())
delta_yz = (z_minus_z2 * y_powers_sum - z_cubed * two_powers_sum) % group.order()
```

### 3.2 검증 방정식

**좌변 (Left Side)**:
```python
left = t * G + tau_x * H
```

**우변 (Right Side)**:
```python
right = z² * V + delta(y,z) * G + x * T1 + x² * T2
```

**검증**:
```python
if left == right:
    # 메인 방정식 검증 성공
    pass
```

**전체 방정식**:
```
t * G + tau_x * H = z² * V + delta(y,z) * G + x * T1 + x² * T2
```

---

## 4. Inner Product Proof 검증

### 4.1 초기 설정

```python
P = A + x * S
u = H  # Blinding generator
g_prime = [y^(-i) * G_vec[i] for i in range(32)]
h_prime = H_vec  # 동일
```

### 4.2 재귀적 검증 (Production Mode)

**라운드 수**: log2(32) = 5 라운드

각 라운드 i (0부터 4까지):

1. **챌린지 계산**:
   ```python
   x_i = SHA256(domain || n || L_i || R_i) mod order
   x_inv = x_i^(-1) mod order
   ```

2. **점 축약**:
   ```python
   P' = x_inv * L_i + P + x_i * R_i
   ```

3. **벡터 축약**:
   ```python
   n = len(g_vec) // 2
   g_left = g_vec[:n]
   g_right = g_vec[n:]
   h_left = h_vec[:n]
   h_right = h_vec[n:]

   # 새로운 벡터
   g_vec' = [x_inv * g_left[j] + x_i * g_right[j] for j in range(n)]
   h_vec' = [x_i * h_left[j] + x_inv * h_right[j] for j in range(n)]
   ```

### 4.3 최종 검증

5라운드 후:
```python
# 최종 벡터 크기: 1
assert len(g_vec_final) == 1
assert len(h_vec_final) == 1

# 최종 검증 방정식
c = a * b  # 내적
P_final == a * g_vec_final[0] + b * h_vec_final[0] + c * u
```

---

## 5. 인코딩 및 직렬화

### 5.1 EC 포인트 (Point)

**형식**: 압축 (Compressed, 33바이트)
- 첫 바이트: `0x02` (y가 짝수) 또는 `0x03` (y가 홀수)
- 나머지 32바이트: x 좌표 (big-endian)

**예시**:
```
A = "0368f80f288e58e1e42127c928ae9e5ca4ef9bc70ad754d5373fa6832d3d17b4fc"
     ^^                                                              (접두사)
       ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^ (x 좌표)
```

**검증**:
- 길이: 정확히 33바이트 (66 hex 문자)
- 첫 바이트: 0x02 또는 0x03
- 무한원점 금지

### 5.2 스칼라 (Scalar)

**형식**: Big-endian, 32바이트

**예시**:
```
tau_x = "3A377B7A12372A2CE9B7DB5A7702F29D6C30412F2262C766FFDA824133738947"
```

**검증**:
- 길이: 정확히 32바이트 (64 hex 문자)
- 값: 0 ≤ scalar < group.order()

### 5.3 Hex 문자열

- 대문자 또는 소문자 (서버는 대소문자 무시)
- 0x 접두사 선택적 (서버는 자동 제거)
- 유효한 hex 문자만 (0-9, a-f, A-F)

---

## 6. 증명 구조 (Proof Structure)

### 6.1 JSON 스키마

```json
{
  "mode": "ZK_ONLY",
  "commitment": "<33바이트 압축 EC 포인트 hex>",
  "proof": {
    "A": "<33바이트 압축 EC 포인트 hex>",
    "S": "<33바이트 압축 EC 포인트 hex>",
    "T1": "<33바이트 압축 EC 포인트 hex>",
    "T2": "<33바이트 압축 EC 포인트 hex>",
    "tau_x": "<32바이트 스칼라 hex>",
    "mu": "<32바이트 스칼라 hex>",
    "t": "<32바이트 스칼라 hex>",
    "inner_product_proof": {
      "L": ["<33바이트 hex>", ...],  // 5개 (log2(32))
      "R": ["<33바이트 hex>", ...],  // 5개
      "a": "<32바이트 스칼라 hex>",
      "b": "<32바이트 스칼라 hex>"
    }
  },
  "challenges": {
    "y": "<32바이트 스칼라 hex>",
    "z": "<32바이트 스칼라 hex>",
    "x": "<32바이트 스칼라 hex>"
  },
  "metadata": {
    "domain": "ICS_BULLETPROOF_VERIFIER_v1",
    "n": 32,
    "encoding": "hex/be/comp33"
  },
  "range_min": 0,
  "range_max": 4294967295,
  "sensor": "<센서 ID>",
  "type": "<센서 타입>",
  "nonce": "<재전송 방지 nonce>"
}
```

### 6.2 필수 필드 (ZK_ONLY 모드)

- `commitment`: Pedersen 커밋먼트 V = v*G + r*H
- `proof.A`: 커밋먼트 A
- `proof.S`: 커밋먼트 S
- `proof.T1`: 커밋먼트 T1
- `proof.T2`: 커밋먼트 T2
- `proof.tau_x`: 블라인딩 팩터
- `proof.mu`: 블라인딩 팩터
- `proof.t`: 다항식 평가 t(x)
- `proof.inner_product_proof.L`: L 벡터 (5개)
- `proof.inner_product_proof.R`: R 벡터 (5개)
- `proof.inner_product_proof.a`: 최종 스칼라 a
- `proof.inner_product_proof.b`: 최종 스칼라 b

---

## 7. 표준 준수 (Standards Compliance)

### 7.1 참조 논문

**Bulletproofs: Short Proofs for Confidential Transactions and More**
- 저자: Benedikt Bünz, Jonathan Bootle, Dan Boneh, Andrew Poelstra, Pieter Wuille, Greg Maxwell
- 연도: 2017
- 링크: https://eprint.iacr.org/2017/1066.pdf

### 7.2 구현 호환성

본 Verifier는 다음과 일치합니다:

1. **Bulletproof 논문 (2017)**:
   - ✅ Fiat-Shamir 챌린지 순서 (y → z → x)
   - ✅ delta(y,z) 계산식
   - ✅ 메인 검증 방정식
   - ✅ Inner Product Argument (IPA) 재귀 검증

2. **도메인 분리**:
   - ✅ 챌린지 계산에 도메인 태그 포함
   - ✅ 비트 길이(n) 포함으로 혼동 공격 방지

3. **차이점**:
   - ⚠️ 본 구현은 단일 범위 증명(single range proof)만 지원
   - ⚠️ Aggregated Bulletproofs는 미지원
   - ⚠️ 도메인 태그가 표준과 다름 (ICS 프로젝트 전용)

---

## 8. 센서(Prover) 구현 가이드

### 8.1 필수 체크리스트

- [ ] secp256k1 곡선 사용 (petlib EcGroup 714 또는 동등)
- [ ] G, H, G_vec, H_vec 생성원을 동일한 방식으로 생성
- [ ] SHA256 해시 함수 사용
- [ ] 도메인 태그 `"ICS_BULLETPROOF_VERIFIER_v1"` 정확히 사용
- [ ] Fiat-Shamir 챌린지 순서: y → z → x
- [ ] EC 포인트는 33바이트 압축 형식으로 인코딩
- [ ] 스칼라는 32바이트 big-endian으로 인코딩
- [ ] Inner Product Proof L, R 벡터는 정확히 5개 (log2(32))
- [ ] 범위: 0 ≤ value < 2^32
- [ ] 메인 검증 방정식 및 delta(y,z)를 정확히 구현

### 8.2 코드 레퍼런스

**서버 Verifier 코드**:
- 도메인 파라미터: `/home/woohyunchoi/ics-server-verifier/crypto/bulletproof_verifier.py` (59-104줄)
- Fiat-Shamir 챌린지: `/home/woohyunchoi/ics-server-verifier/crypto/bulletproof_verifier.py` (165-207줄)
- 메인 검증 방정식: `/home/woohyunchoi/ics-server-verifier/crypto/bulletproof_verifier.py` (592-655줄)
- Inner Product Proof: `/home/woohyunchoi/ics-server-verifier/crypto/bulletproof_verifier.py` (286-425줄)

### 8.3 테스트 방법

1. **로컬 테스트**:
   ```bash
   # 서버 시작 (Production 모드)
   VERIFY_MATH=true BP_DOMAIN=ICS_BULLETPROOF_VERIFIER_v1 BULLETPROOF_DEV_MODE=false \
   python3 server_integrated.py

   # 증명 전송
   curl -X POST http://localhost:8085/api/v1/verify/bulletproof \
     -H "Content-Type: application/json" \
     -d @proof.json
   ```

2. **검증 로그 확인**:
   ```bash
   tail -f logs/server.log | grep -E "(FS\[|Challenge comparison|MATH verification)"
   ```

3. **예상 결과**:
   - ✅ Challenge comparison: y/z/x ALL MATCH
   - ✅ MATH verification: SUCCESS
   - ✅ Processing time: ~20ms

---

## 9. 자주 묻는 질문 (FAQ)

### Q1: 도메인 태그를 변경할 수 있나요?
A: 아니요. 서버와 Prover가 정확히 동일한 `"ICS_BULLETPROOF_VERIFIER_v1"`을 사용해야 합니다.

### Q2: 64비트 범위를 지원하나요?
A: 현재는 32비트만 지원합니다. n=64로 변경하려면 서버 재설정이 필요합니다.

### Q3: 비압축 EC 포인트(65바이트)를 사용할 수 있나요?
A: 기술적으로 가능하지만 권장하지 않습니다. 압축 형식(33바이트)을 사용하세요.

### Q4: Challenge mismatch 오류가 발생하면?
A: Fiat-Shamir 계산을 확인하세요:
   1. 도메인 태그 철자
   2. 비트 길이 인코딩 (4바이트 big-endian)
   3. EC 포인트 인코딩 (압축 형식)
   4. 입력 순서 (y: A||S, z: A||S||y, x: T1||T2||z)

### Q5: MATH verification FAILED가 나오면?
A: Production 모드에서는 완전한 암호학적 검증을 수행합니다:
   1. delta(y,z) 계산 확인
   2. 메인 방정식 좌변/우변 계산 확인
   3. Inner Product Proof L, R 벡터 생성 확인
   4. 최종 a, b 값 확인

---

## 10. 버전 히스토리

- **v2.0** (2025-11-14): Production 모드 전환, 완전한 암호학적 검증
- **v1.1** (2025-11-13): Development 모드 구조적 검증
- **v1.0** (2025-11-12): 초기 Fiat-Shamir 챌린지 검증

---

## 11. 연락처

문제 발생 시:
1. 서버 로그 확인: `/home/woohyunchoi/ics-server-verifier/logs/server.log`
2. Health 체크: `GET http://localhost:8085/health`
3. 대시보드: `http://localhost:8085/dashboard`

---

**문서 끝**
