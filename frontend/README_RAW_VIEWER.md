# RAW 값 Reveal 기능 사용 가이드

## 개요

ICS 센서 모니터링 웹 UI에 추가된 RAW 값 Reveal 기능은 권한 있는 운영자가 특정 센서의 RAW 값을 명시적으로 조회할 수 있도록 합니다.

### 보안 원칙

- ✅ **기본 모니터링 화면에서 RAW 값 자동 노출 금지**
- ✅ **운영자가 명시적으로 "Reveal" 버튼을 눌렀을 때만 표시**
- ✅ **Admin 또는 Operator 역할 필요**
- ✅ **API Key 기반 인증 필수**

---

## 구현된 기능

### 1. 센서 모니터링 테이블에 Reveal 버튼

**컴포넌트**: `SensorTable.tsx`

**기능**:
- 각 센서 데이터 행에 "🔓 RAW" 버튼 추가
- 버튼 클릭 시 해당 nonce로 RAW 값 조회
- 모달로 RAW 값 상세 정보 표시
- 클립보드 복사 기능

**권한**:
- Admin 또는 Operator 역할만 버튼 표시
- 권한 없는 사용자에게는 버튼 숨김 + 안내 메시지

### 2. RAW 값 조회 전용 페이지

**컴포넌트**: `RawViewerPage.tsx`

**기능**:
- 센서 선택 드롭다운
- 조회 개수 선택 (10, 20, 50, 100)
- 최근 N개 RAW 값 테이블 표시
- 각 행마다 복사 버튼

**권한**:
- Admin 또는 Operator 역할 필요
- 권한 없는 사용자에게는 "Access Denied" 화면

---

## 파일 구조

```
frontend/src/
├── types/
│   └── reveal.ts                  # TypeScript 타입 정의
├── services/
│   └── revealApi.ts              # Reveal API 클라이언트
├── utils/
│   └── auth.ts                   # 인증/권한 유틸리티
├── hooks/
│   └── useRevealApi.ts           # Reveal API Hook
├── components/
│   ├── SensorTable.tsx           # 센서 테이블 (Reveal 버튼 포함)
│   ├── SensorTable.css
│   ├── RevealRawModal.tsx        # RAW 값 모달
│   └── RevealRawModal.css
└── pages/
    ├── RawViewerPage.tsx         # RAW 조회 전용 페이지
    └── RawViewerPage.css
```

---

## 사용 시나리오

### 시나리오 1: 테이블에서 개별 RAW 값 조회

1. 운영자가 센서 모니터링 테이블 확인
2. 특정 행에서 "🔓 RAW" 버튼 클릭
3. 모달이 열리며 다음 정보 표시:
   - Timestamp
   - **Raw Value** (강조 표시)
   - Scaled Value
   - Commitment
   - Nonce
   - Verified 상태
4. "📋 Copy" 버튼으로 클립보드 복사
5. "Close" 버튼으로 모달 닫기

### 시나리오 2: 센서별 최근 RAW 값 일괄 조회

1. 상단 탭에서 "RAW 조회" 클릭
2. 센서 선택 (예: DM-FT03)
3. 조회 개수 선택 (예: 20)
4. "🔍 Fetch RAW Values" 버튼 클릭
5. 테이블에 최근 20개 RAW 값 표시
6. 각 행의 복사 버튼으로 개별 데이터 복사

### 시나리오 3: 권한 없는 사용자

1. Viewer 역할 사용자 로그인
2. 센서 테이블에서 Reveal 버튼 숨김
3. "ℹ️ You need admin or operator role..." 안내 표시
4. RAW 조회 탭 접근 시 "Access Denied" 화면

---

## 설치 및 설정

### 1. 환경 변수 설정

`.env` 파일에 API 서버 URL 설정:

```bash
REACT_APP_API_BASE_URL=http://localhost:8085
```

### 2. 사용자 로그인 및 API Key 설정

```typescript
import { setCurrentUser, UserRole } from './utils/auth';

// 로그인 시 사용자 정보 저장
setCurrentUser({
  id: 'user123',
  username: 'admin',
  role: UserRole.ADMIN,
  token: 'dev_admin_key_12345',  // API Key
});
```

### 3. 컴포넌트 사용 예시

#### 센서 테이블 통합

```tsx
import React, { useState, useEffect } from 'react';
import { SensorTable } from './components/SensorTable';
import { SensorRow } from './types/reveal';

function App() {
  const [sensorData, setSensorData] = useState<SensorRow[]>([]);

  useEffect(() => {
    // 센서 데이터 로드 로직
    fetchSensorData();
  }, []);

  const fetchSensorData = async () => {
    // API 호출하여 센서 데이터 가져오기
    const data = await fetch('/api/v1/sensors').then(res => res.json());
    setSensorData(data);
  };

  return (
    <div>
      <h1>Sensor Monitoring Dashboard</h1>
      <SensorTable data={sensorData} onRefresh={fetchSensorData} />
    </div>
  );
}
```

#### RAW 조회 페이지 라우팅

```tsx
import { BrowserRouter, Routes, Route, Link } from 'react-router-dom';
import { RawViewerPage } from './pages/RawViewerPage';

function AppRouter() {
  return (
    <BrowserRouter>
      <nav>
        <Link to="/">Dashboard</Link>
        <Link to="/raw-viewer">RAW 조회</Link>
      </nav>

      <Routes>
        <Route path="/" element={<Dashboard />} />
        <Route path="/raw-viewer" element={<RawViewerPage />} />
      </Routes>
    </BrowserRouter>
  );
}
```

---

## API 연동 테스트

### 1. 테스트 데이터 생성

서버에서 센서 데이터를 Bulletproof 검증 시 `raw_value` 포함하여 전송:

```json
{
  "commitment": "0294D4EE0C1A75...",
  "proof": { ... },
  "sensor": "DM-FT03",
  "ts": 1763188056.632,
  "nonce": "0A33E54FCECEBB26DE6EEC90",
  "raw_value": 206.795,
  "opening": { "x": 206794, "r": "..." }
}
```

### 2. 브라우저 콘솔에서 직접 테스트

```javascript
import { revealByNonce } from './services/revealApi';

// RAW 값 조회 테스트
const result = await revealByNonce(
  'DM-FT03',
  '0A33E54FCECEBB26DE6EEC90',
  'dev_admin_key_12345'
);
console.log(result);
// {
//   sensor: "DM-FT03",
//   ts: "2025-11-15T15:27:36Z",
//   raw_value: 206.795,
//   scaled_value: 206794,
//   ...
// }
```

---

## 에러 처리

### 인증 에러

```
401 Unauthorized: API key not found. Please login.
403 Forbidden: Access denied. You do not have permission to view RAW values.
```

**해결**:
1. 로그인 상태 확인
2. API Key 유효성 확인 (`localStorage.getItem('api_key')`)
3. 사용자 역할 확인 (Admin 또는 Operator 필요)

### 데이터 없음

```
404 Not Found: No data found for sensor: DM-FT03
```

**해결**:
1. 센서가 RAW 값을 전송하고 있는지 확인
2. 서버 로그에서 Reveal 저장 확인 (`[REVEAL] Stored RAW value`)
3. 최근 데이터만 저장되므로 오래된 데이터는 조회 불가 (최대 1000개)

---

## 보안 체크리스트

### 클라이언트 측

- [x] API Key는 localStorage에 안전하게 저장
- [x] 권한 없는 사용자에게 Reveal 버튼 숨김
- [x] API 에러 시 상세 정보는 콘솔에만 로그
- [x] 사용자에게는 간단한 에러 메시지만 표시

### 서버 측 (이미 구현됨)

- [x] API Key 검증
- [x] 401/403 에러 반환
- [x] 로그에 RAW 값 전체 비노출
- [x] Reveal 요청 발생 로그만 기록

---

## 성능 최적화

### 1. API 호출 최소화

```typescript
// ❌ 나쁜 예: 매번 API 호출
sensors.map(sensor => getLatest(sensor, 20));

// ✅ 좋은 예: 사용자가 선택한 센서만 조회
const handleSensorChange = (sensor) => {
  setSelectedSensor(sensor);
  // 버튼 클릭 시에만 조회
};
```

### 2. 로딩 상태 표시

```typescript
const { loading, error, getByNonce } = useRevealApi();

// 로딩 중 버튼 비활성화
<button disabled={loading}>
  {loading ? '⏳ Loading...' : '🔓 RAW'}
</button>
```

---

## 개발자 노트

### 타입 안정성

모든 API 응답은 TypeScript 타입으로 정의되어 있습니다:

```typescript
// types/reveal.ts
export interface RevealByNonceResponse {
  sensor: string;
  ts: string;
  raw_value: number;
  scaled_value: number;
  commitment: string;
  nonce: string;
  verified: boolean;
}
```

### 커스텀 Hook 사용

`useRevealApi` Hook을 사용하면 로딩/에러 상태를 자동으로 관리:

```typescript
const { loading, error, getByNonce, clearError } = useRevealApi();

// 자동으로 loading, error 상태 관리
const data = await getByNonce('DM-FT03', 'nonce123');
```

### 권한 체크 유틸리티

```typescript
import { canViewRawValues, getCurrentUser } from './utils/auth';

const user = getCurrentUser();
if (canViewRawValues(user)) {
  // Reveal 버튼 표시
}
```

---

## FAQ

### Q1: Reveal 버튼이 보이지 않습니다

**A**: 사용자 역할을 확인하세요. Admin 또는 Operator 역할만 RAW 값 조회 가능합니다.

```typescript
// 콘솔에서 확인
console.log(localStorage.getItem('user'));
// {"role": "admin", ...} 이어야 함
```

### Q2: API 호출 시 401 에러 발생

**A**: API Key 확인:

```typescript
console.log(localStorage.getItem('api_key'));
// "dev_admin_key_12345" 또는 설정한 키
```

### Q3: RAW 값이 저장되지 않습니다

**A**: 센서 클라이언트가 `raw_value` 필드를 보내는지 확인:

```json
{
  "sensor": "DM-FT03",
  "nonce": "...",
  "raw_value": 206.795  // ← 필수
}
```

### Q4: 오래된 데이터가 조회되지 않습니다

**A**: 메모리 기반 링 버퍼로 센서당 최대 1000개만 저장됩니다. 오래된 데이터는 자동 삭제됩니다.

---

## 관련 문서

- [Reveal API 명세서](../docs/REVEAL_API_SPEC.md)
- [Production 모드 상태](../docs/PRODUCTION_MODE_STATUS.md)

---

**문서 버전**: 1.0
**최종 업데이트**: 2025-11-15
**작성자**: ICS 프론트엔드 팀
