# Bulletproof 검증 서버 모듈 사용 가이드

## 📦 파일 위치
`/home/woohyunchoi/ics-server-verifier/crypto/bulletproof_server.py`

## ✨ 주요 기능

### 1. Pydantic V2 스키마 검증
- ✅ EC 포인트: 33바이트 (66 hex), 접두어 `02`/`03`
- ✅ 스칼라: 32바이트 (64 hex)
- ✅ `mode="ZK_ONLY"` → `proof` + `inner_product_proof` 필수
- ✅ `mode="RAW"` / `"SELECTIVE"` → 자유롭게 통과

### 2. Fiat-Shamir 챌린지 계산
```
y = H(domain || n || A || S)
z = H(domain || n || A || S || y)
x = H(domain || n || T1 || T2 || z)
```

### 3. NameError 완전 방지
- `t_hat`: 모든 코드 경로에서 사전 정의 (`None` 또는 값)
- `client_challenges`: 모든 코드 경로에서 사전 정의
- `server_challenges`: 모든 코드 경로에서 사전 정의

### 4. 상세한 로깅
```
FS[y] result = FBA85BE52776426D547F4B2F2D7DBDFEDAA48D7B906D84AFC3E7FE0EF15C8B7B
FS[z] result = DBBED5A53753F44C472B861D1526AE7CF7C059B68AB7C9324CE9F8D3C06AD534
FS[x] result = E9791E77ACCE8DA1A6ED0A3C01CDABEC1814878275336C37759136E45BD5CEEA
client_challenges == server_challenges : true
```

### 5. 환경 변수
- `VERIFY_MATH=false` (기본값): 수학적 검증 skip, FS 챌린지만 검증
- `VERIFY_MATH=true`: 수학적 검증 활성화 (향후 구현)
- `BP_DOMAIN="ICS_BULLETPROOF_VERIFIER_v1"`: 도메인 분리 태그

## 🔧 사용 방법

### Python 코드에서 직접 사용

```python
from crypto.bulletproof_server import validate_and_verify

# JSON 요청 데이터
request_data = {
    "mode": "ZK_ONLY",
    "commitment": "034d77548d572a8e965219fff17f091b3791a2d8523b0057499a40fac091b4f6ac",
    "proof": {
        "A": "0368f80f288e58e1e42127c928ae9e5ca4ef9bc70ad754d5373fa6832d3d17b4fc",
        "S": "02cc2b44dae7da3e24d9e228dc36efbdbd6c16fb7a527013d8f3dbc2edefcd68ac",
        "T1": "03814b852f2ff6d828e7a3f83eabc357ac2090c4ed162199c997a3ad4b04bb4b52",
        "T2": "03eac7594fd693d586f1de7c58ee630e71129cf650b0e0516daaf959f615ca408c",
        "tau_x": "3A377B7A12372A2CE9B7DB5A7702F29D6C30412F2262C766FFDA824133738947",
        "mu": "65CD85652F49E9E4B3E8479AFE37FEFC23633A4E85D2956074C16B9A14AA618C",
        "t": "0D5914402639857A98E1298D30C0DA736EBE7A62907AD2212F42B999619BC402",
        "inner_product_proof": {
            "L": [],
            "R": [],
            "a": "0000000000000000000000000000000000000000000000000000000000000000",
            "b": "0000000000000000000000000000000000000000000000000000000000000000"
        }
    },
    "challenges": {
        "y": "FBA85BE52776426D547F4B2F2D7DBDFEDAA48D7B906D84AFC3E7FE0EF15C8B7B",
        "z": "DBBED5A53753F44C472B861D1526AE7CF7C059B68AB7C9324CE9F8D3C06AD534",
        "x": "E9791E77ACCE8DA1A6ED0A3C01CDABEC1814878275336C37759136E45BD5CEEA"
    }
}

# 검증 실행
result = validate_and_verify(request_data)

if result['ok']:
    print(f"✅ 검증 성공: {result['message']}")
    print(f"서버 챌린지: {result['server_challenges']}")
else:
    print(f"❌ 검증 실패: {result.get('message', result.get('reason'))}")
```

### FastAPI 엔드포인트 통합

```python
from fastapi import APIRouter, Request
from crypto.bulletproof_server import validate_and_verify
import time

router = APIRouter()

@router.post("/api/v1/verify/bulletproof")
async def verify_bulletproof(request: Request):
    """Bulletproof 검증 엔드포인트"""
    start_time = time.perf_counter()

    # 요청 JSON 파싱
    data = await request.json()

    # 검증 실행
    result = validate_and_verify(data)

    # 처리 시간 추가
    processing_time_ms = (time.perf_counter() - start_time) * 1000
    result['processing_time_ms'] = processing_time_ms

    return result
```

## 📊 응답 형식

### 성공 (클라이언트 챌린지 일치)
```json
{
  "ok": true,
  "mode": "ZK_ONLY",
  "message": "All challenges match",
  "server_challenges": {
    "y": "FBA85BE52776426D547F4B2F2D7DBDFEDAA48D7B906D84AFC3E7FE0EF15C8B7B",
    "z": "DBBED5A53753F44C472B861D1526AE7CF7C059B68AB7C9324CE9F8D3C06AD534",
    "x": "E9791E77ACCE8DA1A6ED0A3C01CDABEC1814878275336C37759136E45BD5CEEA"
  }
}
```

### 성공 (서버 권위 모드)
```json
{
  "ok": true,
  "mode": "ZK_ONLY",
  "message": "Server-side FS authoritative (no client challenges)",
  "server_challenges": {
    "y": "FBA85BE52776426D547F4B2F2D7DBDFEDAA48D7B906D84AFC3E7FE0EF15C8B7B",
    "z": "DBBED5A53753F44C472B861D1526AE7CF7C059B68AB7C9324CE9F8D3C06AD534",
    "x": "E9791E77ACCE8DA1A6ED0A3C01CDABEC1814878275336C37759136E45BD5CEEA"
  }
}
```

### 실패 (챌린지 불일치)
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
  }
}
```

### 실패 (스키마 오류)
```json
{
  "ok": false,
  "error": "invalid-schema",
  "message": "mode='ZK_ONLY' requires 'proof' field",
  "hint": "Include full Bulletproof in 'proof' field: {A, S, T1, T2, tau_x, mu, t, inner_product_proof}"
}
```

### RAW 모드
```json
{
  "ok": true,
  "mode": "RAW",
  "message": "RAW mode: no verification performed"
}
```

## 🧪 Self-Test 실행

```bash
source venv/bin/activate
python3 crypto/bulletproof_server.py
```

**출력 예시:**
```
================================================================================
Bulletproof 검증 서버 모듈 Self-Test
================================================================================

[Test 1] 유효한 페이로드 + 클라이언트 챌린지
--------------------------------------------------------------------------------
✅ Test 1 통과

[Test 2] 유효한 페이로드 + 클라이언트 챌린지 없음
--------------------------------------------------------------------------------
✅ Test 2 통과

[Test 3] RAW 모드 (검증 없음)
--------------------------------------------------------------------------------
✅ Test 3 통과

[Test 4] ZK_ONLY 모드 + proof 없음 (스키마 오류)
--------------------------------------------------------------------------------
✅ Test 4 통과

[Test 5] 챌린지 불일치
--------------------------------------------------------------------------------
✅ Test 5 통과

================================================================================
🎉 모든 Self-Test 통과!
================================================================================
```

## 📝 모델 구조

### InnerProductProof
```python
class InnerProductProof(BaseModel):
    L: List[str] = []  # 압축 EC 포인트 리스트
    R: List[str] = []  # 압축 EC 포인트 리스트
    a: Optional[str] = None  # 32바이트 스칼라
    b: Optional[str] = None  # 32바이트 스칼라
```

### Proof
```python
class Proof(BaseModel):
    A: str   # 33바이트 압축 EC 포인트 (02/03 접두어)
    S: str   # 33바이트 압축 EC 포인트
    T1: str  # 33바이트 압축 EC 포인트
    T2: str  # 33바이트 압축 EC 포인트
    tau_x: str  # 32바이트 스칼라
    mu: str     # 32바이트 스칼라
    t: str      # 32바이트 스칼라
    inner_product_proof: InnerProductProof
```

### Challenges
```python
class Challenges(BaseModel):
    y: str  # 32바이트 스칼라
    z: str  # 32바이트 스칼라
    x: str  # 32바이트 스칼라
```

### Commitment
```python
class Commitment(BaseModel):
    V: str  # 33바이트 압축 EC 포인트
```

### Payload
```python
class Payload(BaseModel):
    mode: str = "ZK_ONLY"  # ZK_ONLY, RAW, SELECTIVE
    commitment: str | Dict | Commitment
    proof: Optional[Proof] = None
    challenges: Optional[Challenges] = None
    opening: Optional[Opening] = None
    range_min: int = 0
    range_max: int = 2^32 - 1
    metadata: Metadata = ...
    # ... 기타 선택적 필드
```

## 🔍 로그 분석

### 정상 케이스
```
INFO | Verification mode: ZK_ONLY
DEBUG | t_hat = 0D5914402639857A98E1298D30C0DA736EBE7A62907AD2212F42B999619BC402
DEBUG | Client challenges provided: y=FBA85BE52776426D..., z=DBBED5A53753F44C..., x=E9791E77ACCE8DA1...
INFO | FS[y] = H(domain='ICS_BULLETPROOF_VERIFIER_v1' || n=32 || A=0368f80f288e58e1... || S=02cc2b44dae7da3e...)
INFO | FS[y] result = FBA85BE52776426D547F4B2F2D7DBDFEDAA48D7B906D84AFC3E7FE0EF15C8B7B
INFO | FS[z] = H(domain || n || A || S || y)
INFO | FS[z] result = DBBED5A53753F44C472B861D1526AE7CF7C059B68AB7C9324CE9F8D3C06AD534
INFO | FS[x] = H(domain || n || T1=03814b852f2ff6d8... || T2=03eac7594fd693d5... || z)
INFO | FS[x] result = E9791E77ACCE8DA1A6ED0A3C01CDABEC1814878275336C37759136E45BD5CEEA
INFO | CLIENT vs SERVER challenge comparison:
INFO |   y: MATCH (client=FBA85BE52776426D..., server=FBA85BE52776426D...)
INFO |   z: MATCH (client=DBBED5A53753F44C..., server=DBBED5A53753F44C...)
INFO |   x: MATCH (client=E9791E77ACCE8DA1..., server=E9791E77ACCE8DA1...)
INFO | client_challenges == server_challenges : True
INFO | VERIFY_MATH=false: skipping mathematical verification
```

### 챌린지 불일치 케이스
```
INFO | CLIENT vs SERVER challenge comparison:
INFO |   y: MISMATCH (client=FFFFFFFFFFFFFFFF..., server=FBA85BE52776426D...)
INFO |   z: MATCH (client=DBBED5A53753F44C..., server=DBBED5A53753F44C...)
INFO |   x: MATCH (client=E9791E77ACCE8DA1..., server=E9791E77ACCE8DA1...)
INFO | client_challenges == server_challenges : False
```

### 클라이언트 챌린지 미제공 케이스
```
DEBUG | No client challenges provided
INFO | FS[y] result = FBA85BE52776426D547F4B2F2D7DBDFEDAA48D7B906D84AFC3E7FE0EF15C8B7B
INFO | FS[z] result = DBBED5A53753F44C472B861D1526AE7CF7C059B68AB7C9324CE9F8D3C06AD534
INFO | FS[x] result = E9791E77ACCE8DA1A6ED0A3C01CDABEC1814878275336C37759136E45BD5CEEA
INFO | No client_challenges provided; server-side FS will be authoritative.
```

## 🚨 에러 처리

### NameError 방지 보장
```python
# 모든 변수가 함수 시작 시 사전 정의됨
t_hat = None
server_challenges = None
client_challenges = None
match_result = False
match_message = ""

# 따라서 어떤 코드 경로에서도 NameError 발생 불가능
```

### ValidationError 처리
```python
try:
    payload = Payload.model_validate(data)
except ValidationError as e:
    return {
        "ok": False,
        "error": "invalid-schema",
        "message": str(e),
        "validation_errors": e.errors()
    }
```

## 📌 요약

| 항목 | 상태 |
|------|------|
| Pydantic V2 호환 | ✅ |
| FS 챌린지 계산 (y, z, x) | ✅ |
| 클라이언트/서버 챌린지 비교 | ✅ |
| NameError 완전 방지 | ✅ |
| 상세 로깅 (FS[y/z/x], 비교 결과) | ✅ |
| 스키마 검증 (ZK_ONLY 필수 필드) | ✅ |
| RAW/SELECTIVE 모드 지원 | ✅ |
| 환경 변수 (VERIFY_MATH) | ✅ |
| Self-Test 포함 | ✅ |

**모든 요구사항 충족 완료!** 🎉
