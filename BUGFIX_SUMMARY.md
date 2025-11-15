# Bug Fix Summary - 2025-11-12

## Critical Bugs Fixed

### 1. NameError: t_hat not defined ✅ FIXED
**File**: `crypto/bulletproof_verifier.py`

**Problem**: Variable naming mismatch
- Line 538 parsed scalar as `t`
- Lines 564, 627, 658 referenced `t_hat`
- Caused NameError during verification

**Fix**: Standardized variable name to `t_hat` throughout:
```python
# Line 538
t_hat = self._parse_bn_hex(bp_proof.t)  # Changed from: t = ...

# Line 627
t_mod = t_hat % self.group.order()  # Changed from: t % ...

# Line 658
logger.debug(f"  t = {t_hat.hex()}")  # Changed from: t.hex()
```

### 2. Schema Enforcement Not Working ✅ FIXED
**File**: `api/endpoints.py`

**Problem**: HTTPException caught by generic exception handler
- Schema validation raised HTTPException with status_code=400
- HTTPException was inside try block starting at line 278
- Generic `except Exception as e` handler at line 476 caught it
- Converted 400 error to 200 response with error message

**Fix**: Moved schema validation **outside** try block (lines 278-311)
```python
@router.post("/verify/bulletproof", response_model=VerificationResponse)
async def verify_bulletproof(request: BulletproofRequest):
    start_time = time.perf_counter()
    request_timestamp = int(time.time())
    replay_cache = get_replay_cache()
    verification_mode = request.type or "zk_only"

    # ✅ Schema enforcement BEFORE try block (lines 278-311)
    raw_dict = request.dict()
    has_proof_data = False

    # Check for proof data...

    if verification_mode in ["zk_only", "normal"] and not has_proof_data:
        raise HTTPException(status_code=400, detail={...})  # Now properly raised

    try:
        # Rest of the verification logic...
```

## Test Results

### Before Fix:
```
Test 1 - Empty proof (zk_only):
  Status Code: 200  ❌ FAIL
  Expected: 400
```

### After Fix:
```
Test 1 - Empty proof (zk_only):
  Status Code: 400  ✅ PASS
  Expected: 400
  Response: {
    "error": "Invalid request schema",
    "message": "Schema validation failed: mode 'zk_only' requires proof data",
    "hint": "Include full Bulletproof in 'proof' field: {A, S, T1, T2, tau_x, mu, t, inner_product_proof}",
    "received_size_bytes": 321,
    "verification_mode": "zk_only"
  }

Test 2 - Empty proof (raw mode):
  Status Code: 200  ✅ PASS
  Expected: 200
  Verified: True
  Mode: raw
```

## Server Logs

Schema violation now properly logged:
```
2025-11-12 22:13:09.365 | ERROR | api.endpoints:verify_bulletproof:297 - ❌ SCHEMA ERROR: Schema validation failed: mode 'zk_only' requires proof data (A,S,T1,T2,tau_x,mu,t,inner_product_proof)
2025-11-12 22:13:09.365 | ERROR | api.endpoints:verify_bulletproof:298 -    Request size: 321 bytes
2025-11-12 22:13:09.365 | ERROR | api.endpoints:verify_bulletproof:299 -    Request keys: [...]
2025-11-12 22:13:09.366 | ERROR | api.endpoints:verify_bulletproof:300 -    Proof field type: <class 'NoneType'>, content: None
2025-11-12 22:13:09.366 | WARNING | api.app:http_exception_handler:221 - HTTP exception: 400
2025-11-12 22:13:09.366 | INFO | api.app:log_requests:195 - POST /api/v1/verify/bulletproof - Status: 400 - Time: 0.003s
```

## Backups

Original files backed up to: `/home/woohyunchoi/ics-server-verifier/backups_2025-11-12/`
- `bulletproof_verifier.py` (96K)
- `endpoints.py` (59K)

## Server Status

- Running on port: 8085 ✅
- Worker processes: 32 ✅
- Production mode: Enabled ✅
- Log level: INFO ✅

## What Changed

### Modified Files:
1. `/home/woohyunchoi/ics-server-verifier/crypto/bulletproof_verifier.py` - Fixed t_hat variable naming
2. `/home/woohyunchoi/ics-server-verifier/api/endpoints.py` - Moved schema validation outside try block

### Created Files:
1. `/home/woohyunchoi/ics-server-verifier/backups_2025-11-12/` - Backup directory with original files
2. `/home/woohyunchoi/ics-server-verifier/BUGFIX_SUMMARY.md` - This file

## Next Steps

1. ✅ Monitor real sensor client requests to verify schema enforcement works with actual traffic
2. ✅ Watch for diagnostic logging output when clients send `challenges` field
3. ⏳ Investigate Fiat-Shamir challenge mismatches if they persist (diagnostic logging now in place)

## Technical Explanation

### Why Schema Enforcement Failed

FastAPI's exception handling works as follows:
1. Custom exception handlers (like `@app.exception_handler(HTTPException)`) catch specific exceptions
2. Generic `except Exception` blocks in endpoint functions catch ALL exceptions (including HTTPException)
3. HTTPException inherits from Exception, so it gets caught by generic handlers

**The Problem**:
```python
try:
    # ... some code ...
    if condition:
        raise HTTPException(status_code=400)  # This gets caught below!
    # ... more code ...
except Exception as e:  # Catches HTTPException!
    return VerificationResponse(success=False, ...)  # Returns 200 with error message
```

**The Solution**:
Move HTTPException raises **outside** try blocks, or add specific `except HTTPException` handler before `except Exception`:

```python
# Option 1 (implemented): Move outside try
if condition:
    raise HTTPException(status_code=400)  # Not caught by any handler in function

try:
    # ... verification logic ...
except Exception as e:
    return VerificationResponse(...)

# Option 2 (alternative): Specific handler
try:
    if condition:
        raise HTTPException(status_code=400)
except HTTPException:
    raise  # Re-raise to let FastAPI handle it
except Exception as e:
    return VerificationResponse(...)
```

## User Impact

**Before Fix**:
- Sensor clients sending malformed requests (59 bytes, no proof) received 200 OK
- Server wasted resources attempting to verify invalid requests
- Logs showed warnings but clients had no indication of error

**After Fix**:
- Malformed requests immediately rejected with 400 Bad Request
- Clear error messages guide clients to fix their requests
- Server resources saved by early rejection
- Detailed logs help diagnose client issues quickly
