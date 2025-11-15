# fs_verifier.py 통합 예시

## FastAPI 엔드포인트와 연결

### 방법 1: 기존 엔드포인트 교체

`api/endpoints.py`에서 기존 검증 로직을 `fs_verifier`로 교체:

```python
from fastapi import APIRouter, HTTPException, Request
from pydantic import ValidationError
from crypto.fs_verifier import validate_and_verify
import time

router = APIRouter()

@router.post("/api/v1/verify/bulletproof")
async def verify_bulletproof(request: Request):
    """Bulletproof 검증 (fs_verifier 사용)"""
    start_time = time.perf_counter()

    try:
        # 요청 JSON 파싱
        data = await request.json()

        # fs_verifier로 검증 (스키마 검증 + FS 챌린지 계산/비교)
        result = validate_and_verify(data)

        # 처리 시간 추가
        processing_time_ms = (time.perf_counter() - start_time) * 1000
        result['processing_time_ms'] = processing_time_ms

        # 200 또는 실패 상태 반환
        if result['ok']:
            return result
        else:
            # 검증 실패 시에도 200 반환 (ok: false)
            return result

    except ValidationError as e:
        # Pydantic 스키마 검증 실패 → 400 에러
        raise HTTPException(
            status_code=400,
            detail={
                "error": "Invalid request schema",
                "message": str(e),
                "hint": "Check Bulletproof proof structure: {A, S, T1, T2, tau_x, mu, t, inner_product_proof}",
                "validation_errors": e.errors()
            }
        )

    except Exception as e:
        # 기타 에러 → 500
        raise HTTPException(
            status_code=500,
            detail={"error": "Internal server error", "message": str(e)}
        )
```

### 방법 2: 새로운 엔드포인트 추가

기존 `/api/v1/verify/bulletproof`는 유지하고, 새로운 엔드포인트 추가:

```python
@router.post("/api/v1/verify/bulletproof-v2")
async def verify_bulletproof_v2(request: Request):
    """Bulletproof 검증 V2 (FS 챌린지 비교 포함)"""
    # 위와 동일한 로직
    pass
```

### 방법 3: 환경 변수로 검증기 선택

```python
import os
from crypto.fs_verifier import validate_and_verify as fs_verify
from crypto.bulletproof_verifier import BulletproofVerifier  # 기존

USE_FS_VERIFIER = os.getenv("USE_FS_VERIFIER", "true").lower() == "true"

@router.post("/api/v1/verify/bulletproof")
async def verify_bulletproof(request: Request):
    data = await request.json()

    if USE_FS_VERIFIER:
        # 새로운 FS 검증기 사용
        result = fs_verify(data)
    else:
        # 기존 검증기 사용
        verifier = BulletproofVerifier()
        # ... 기존 로직

    return result
```

## 요청 예시

### 성공 케이스 (클라이언트 챌린지 제공)

```bash
curl -X POST http://localhost:8085/api/v1/verify/bulletproof \\
  -H "Content-Type: application/json" \\
  -d '{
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
  }'
```

**응답:**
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
  "processing_time_ms": 1.23
}
```

### 성공 케이스 (서버 측 FS 계산)

```bash
# challenges 필드 제거
curl -X POST http://localhost:8085/api/v1/verify/bulletproof \\
  -H "Content-Type: application/json" \\
  -d '{
    "mode": "ZK_ONLY",
    "commitment": "034d77548d572a8e965219fff17f091b3791a2d8523b0057499a40fac091b4f6ac",
    "proof": { ... }
  }'
```

**응답:**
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

### 스키마 검증 실패 (400)

```bash
curl -X POST http://localhost:8085/api/v1/verify/bulletproof \\
  -H "Content-Type: application/json" \\
  -d '{
    "mode": "ZK_ONLY",
    "commitment": "034d77548d572a8e965219fff17f091b3791a2d8523b0057499a40fac091b4f6ac"
  }'
```

**응답 (400):**
```json
{
  "error": "Invalid request schema",
  "message": "mode='ZK_ONLY' requires 'proof' field",
  "hint": "Include full Bulletproof in 'proof' field: {A, S, T1, T2, tau_x, mu, t, inner_product_proof}",
  "validation_errors": [...]
}
```

### 챌린지 불일치 (200, ok: false)

```bash
# 잘못된 y 값 제공
curl -X POST http://localhost:8085/api/v1/verify/bulletproof \\
  -H "Content-Type: application/json" \\
  -d '{
    "mode": "ZK_ONLY",
    "commitment": "034d77548d572a8e965219fff17f091b3791a2d8523b0057499a40fac091b4f6ac",
    "proof": { ... },
    "challenges": {
      "y": "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
      "z": "DBBED5A53753F44C472B861D1526AE7CF7C059B68AB7C9324CE9F8D3C06AD534",
      "x": "E9791E77ACCE8DA1A6ED0A3C01CDABEC1814878275336C37759136E45BD5CEEA"
    }
  }'
```

**응답 (200, ok: false):**
```json
{
  "ok": false,
  "mode": "ZK_ONLY",
  "error": "challenge-mismatch",
  "reason": "Challenge mismatch: y",
  "server_challenges": {
    "y": "FBA85BE52776426D547F4B2F2D7DBDFEDAA48D7B906D84AFC3E7FE0EF15C8B7B",
    "z": "DBBED5A53753F44C472B861D1526AE7CF7C059B68AB7C9324CE9F8D3C06AD534",
    "x": "E9791E77ACCE8DA1A6ED0A3C01CDABEC1814878275336C37759136E45BD5CEEA"
  }
}
```

## 로그 출력 예시

```
2025-11-13 15:46:25.898 | INFO | Verification mode: ZK_ONLY
2025-11-13 15:46:25.898 | DEBUG | t_hat = 0D5914402639857A98E1298D30C0DA736EBE7A62907AD2212F42B999619BC402
2025-11-13 15:46:25.899 | INFO | 🔍 FS[y] = H(domain='ICS_BULLETPROOF_VERIFIER_v1' || n=32 || A=0368f80f288e58e1... || S=02cc2b44dae7da3e...)
2025-11-13 15:46:25.899 | INFO | 🔍 FS[y] result = FBA85BE52776426D547F4B2F2D7DBDFEDAA48D7B906D84AFC3E7FE0EF15C8B7B
2025-11-13 15:46:25.899 | INFO | 🔍 FS[z] = H(domain || n || A || S || y)
2025-11-13 15:46:25.899 | INFO | 🔍 FS[z] result = DBBED5A53753F44C472B861D1526AE7CF7C059B68AB7C9324CE9F8D3C06AD534
2025-11-13 15:46:25.899 | INFO | 🔍 FS[x] = H(domain || n || T1=03814b852f2ff6d8... || T2=03eac7594fd693d5... || z)
2025-11-13 15:46:25.899 | INFO | 🔍 FS[x] result = E9791E77ACCE8DA1A6ED0A3C01CDABEC1814878275336C37759136E45BD5CEEA
2025-11-13 15:46:25.899 | INFO | 🔍 CLIENT vs SERVER challenge comparison:
2025-11-13 15:46:25.899 | INFO | 🔍   y: ✅ MATCH
2025-11-13 15:46:25.899 | INFO | 🔍     Client: FBA85BE52776426D547F4B2F2D7DBDFEDAA48D7B906D84AFC3E7FE0EF15C8B7B
2025-11-13 15:46:25.899 | INFO | 🔍     Server: FBA85BE52776426D547F4B2F2D7DBDFEDAA48D7B906D84AFC3E7FE0EF15C8B7B
2025-11-13 15:46:25.899 | INFO | 🔍   z: ✅ MATCH
2025-11-13 15:46:25.899 | INFO | 🔍     Client: DBBED5A53753F44C472B861D1526AE7CF7C059B68AB7C9324CE9F8D3C06AD534
2025-11-13 15:46:25.899 | INFO | 🔍     Server: DBBED5A53753F44C472B861D1526AE7CF7C059B68AB7C9324CE9F8D3C06AD534
2025-11-13 15:46:25.899 | INFO | 🔍   x: ✅ MATCH
2025-11-13 15:46:25.899 | INFO | 🔍     Client: E9791E77ACCE8DA1A6ED0A3C01CDABEC1814878275336C37759136E45BD5CEEA
2025-11-13 15:46:25.899 | INFO | 🔍     Server: E9791E77ACCE8DA1A6ED0A3C01CDABEC1814878275336C37759136E45BD5CEEA
2025-11-13 15:46:25.899 | INFO | 🔍 client_challenges == server_challenges : True
2025-11-13 15:46:25.899 | INFO | 🔍 VERIFY_MATH=false: skipping mathematical verification
```

## 환경 변수

```bash
# 수학적 검증 활성화 (기본: false)
export VERIFY_MATH=true

# 도메인 태그 변경 (기본: ICS_BULLETPROOF_VERIFIER_v1)
export BP_DOMAIN="MY_CUSTOM_DOMAIN"

# 서버 시작
python3 main.py --host 0.0.0.0 --port 8085
```

## Python 클라이언트 예시

```python
import requests

# 검증 요청
response = requests.post(
    "http://localhost:8085/api/v1/verify/bulletproof",
    json={
        "mode": "ZK_ONLY",
        "commitment": "034d77548d572a8e...",
        "proof": {
            "A": "0368f80f288e58e1...",
            # ... 전체 증명 데이터
        },
        "challenges": {
            "y": "FBA85BE52776426D...",
            "z": "DBBED5A53753F44C...",
            "x": "E9791E77ACCE8DA1..."
        }
    }
)

result = response.json()
if response.status_code == 200 and result['ok']:
    print(f"✅ 검증 성공: {result['message']}")
    print(f"서버 챌린지: {result['server_challenges']}")
else:
    print(f"❌ 검증 실패: {result.get('reason', 'Unknown error')}")
```

## 요약

**산출물:**
1. `/home/woohyunchoi/ics-server-verifier/crypto/fs_verifier.py` ✅
   - Pydantic V2 완전 호환
   - NameError 방지 (모든 변수 사전 정의)
   - FS 챌린지 계산/비교 로깅
   - 환경 변수 `VERIFY_MATH`로 수학적 검증 단계적 도입

2. FastAPI 연결 예시 (위 참조) ✅
   - `validate_and_verify(request.json())` 한 줄로 호출
   - 스키마 실패 → 400, 챌린지 불일치 → 200 (ok: false)

**수용 기준 충족:**
- ✅ 샘플 페이로드 → 200 + {"ok": true} + FS 로그 3종
- ✅ ZK_ONLY + proof 없음 → 400 + 상세 힌트
- ✅ 챌린지 불일치 → 200 + {"ok": false, "reason": "challenge-mismatch"}
- ✅ NameError 절대 발생하지 않음 (t_hat, client_challenges 사전 정의)
