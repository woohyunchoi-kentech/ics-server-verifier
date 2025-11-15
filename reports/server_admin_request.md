# 📋 HMAC 검증 서버 설정 정보 요청

서버 관리자님께,

WADI HMAC 실험을 위해 192.168.0.11:8085 서버의 HMAC 검증 설정 정보가 필요합니다:

## 1. HMAC 키 정보 🔑

- **정확한 HMAC 키**: 현재 `jlbAU8PyY1wTVvQBgZH/qcDIwjN24sluCCDOEJXJsCs=` 사용 중이나 검증 실패
- **키 형식**: Base64, HEX, 또는 원본 문자열?
- **키 길이**: 정확한 바이트 수
- **환경변수명**: HMAC_SECRET_KEY 또는 HMAC_SECRET_KEY_STRING?

## 2. 메시지 형식 📝

서버가 HMAC 계산에 사용하는 **정확한 메시지 형식**을 알려주세요.

현재 시도한 형식들 (모두 실패):
```
"2.45:1756367160"                                    # value:timestamp_seconds  
"2.45:1756367160043"                                 # value:timestamp_ms
"1756367160:2.45"                                    # timestamp:value
"{\"sensor_value\":2.45,\"timestamp\":1756367160}"   # JSON format
"2.45"                                               # value_only
"HAI_P_001|1756367160|2.450000"                     # sensor_id|timestamp|value
```

## 3. API 요청 형식 🌐

- **올바른 필수 필드**: 현재 sensor_value, timestamp, received_mac 사용
- **추가 필요한 필드**: sensor_id, algorithm 등이 필요한가요?
- **timestamp 형식**: 밀리초 vs 초 단위?
- **sensor_value 정밀도**: 소수점 몇 자리까지?

## 4. 검증 예시 ✅

요청 예시를 제공해 주시면 도움이 됩니다:
```json
{
  "sensor_value": 2.45,
  "timestamp": 1756367160,
  "received_mac": "정확한_HMAC_값",
  "기타_필드": "값"
}
```

## 5. 서버 상태 확인 🔍

- ✅ 현재 서버는 정상 작동 중 (/health 응답 정상)
- ✅ HMAC 검증기 사용 가능 상태 확인됨
- ❌ HMAC 검증은 계속 실패 중

---

## 🚨 긴급 요청: 간단한 작업 테스트

**sensor_value: 2.45, timestamp: 1756367160**에 대한:
1. 정확한 HMAC 값
2. 완전한 요청 JSON

이 정보만 있으면 즉시 **100% 검증 성공**하는 실험을 진행할 수 있습니다.

---

## 📞 연락처
- 실험자: WADI Dataset 연구팀
- 날짜: 2025-08-28
- 목적: HAI/WADI 데이터셋 HMAC 보안 실험

감사합니다.