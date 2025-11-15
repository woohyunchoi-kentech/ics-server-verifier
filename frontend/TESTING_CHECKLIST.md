# RAW Reveal 기능 테스트 체크리스트

## 테스트 시나리오

### 1. 행 단위 Reveal 동작 ✅

#### 1.1 정상 시나리오
- [ ] 센서 테이블에서 "🔓 RAW" 버튼 표시 확인
- [ ] RAW 버튼 클릭 시 로딩 표시 (⏳)
- [ ] 모달 정상 오픈
- [ ] 모달에 다음 데이터 표시:
  - [ ] Timestamp
  - [ ] Raw Value (강조 표시)
  - [ ] Scaled Value
  - [ ] Commitment
  - [ ] Nonce
  - [ ] Verified 상태 (✅/❌)
- [ ] "📋 Copy" 버튼으로 클립보드 복사 동작
- [ ] "Close" 버튼으로 모달 닫기
- [ ] 모달 외부 클릭으로 모달 닫기

#### 1.2 에러 시나리오
- [ ] 잘못된 API Key로 403 에러 처리
- [ ] 존재하지 않는 nonce로 404 에러 처리
- [ ] 네트워크 에러 시 사용자 친화적 메시지 표시
- [ ] 에러 발생 후 재시도 가능

---

### 2. 센서별 최근 RAW 조회 탭 ✅

#### 2.1 정상 시나리오
- [ ] "RAW 조회" 탭 표시
- [ ] 센서 드롭다운에 센서 목록 표시
- [ ] 조회 개수 선택 (10, 20, 50, 100)
- [ ] "🔍 Fetch RAW Values" 버튼 클릭
- [ ] 로딩 상태 표시
- [ ] 테이블에 RAW 값 목록 표시:
  - [ ] Timestamp
  - [ ] Raw Value (강조)
  - [ ] Scaled Value
  - [ ] Commitment (일부만 표시)
  - [ ] Verified 상태
- [ ] 각 행의 복사 버튼 동작 확인

#### 2.2 엣지 케이스
- [ ] 센서 목록이 비어있을 때 처리
- [ ] RAW 데이터가 없을 때 안내 메시지
- [ ] 버튼 비활성화 (로딩 중, 센서 미선택)

---

### 3. 권한 없는 사용자 처리 ✅

#### 3.1 Viewer 역할 사용자
- [ ] 센서 테이블에서 RAW 버튼 숨김
- [ ] "ℹ️ You need admin or operator role..." 안내 표시
- [ ] RAW 조회 탭 클릭 시 "Access Denied" 화면
- [ ] "🔒 Access Denied" 메시지 표시
- [ ] 관리자에게 문의하라는 안내

#### 3.2 로그인하지 않은 사용자
- [ ] API 호출 시 "API key not found" 에러
- [ ] 로그인 페이지로 리다이렉트 (선택적)

---

### 4. 성능 및 UX ✅

#### 4.1 로딩 상태
- [ ] 버튼 클릭 시 즉시 로딩 표시
- [ ] 로딩 중 버튼 비활성화
- [ ] 로딩 중 재클릭 방지

#### 4.2 반응형 디자인
- [ ] 모바일 화면에서 모달 정상 표시
- [ ] 테이블 가로 스크롤 지원
- [ ] 작은 화면에서 버튼 크기 적절

#### 4.3 애니메이션
- [ ] 모달 오픈 애니메이션 (fadeIn, slideUp)
- [ ] 탭 전환 애니메이션
- [ ] 버튼 호버 효과

---

### 5. 보안 체크 ✅

#### 5.1 인증/인가
- [ ] API Key 없이 요청 시 401 에러
- [ ] 잘못된 API Key로 요청 시 403 에러
- [ ] 권한 없는 역할로 Reveal 시도 시 차단

#### 5.2 로깅
- [ ] 브라우저 콘솔에만 상세 에러 로그
- [ ] 사용자에게는 간단한 메시지만 표시
- [ ] API 호출 시 적절한 로그 레벨

#### 5.3 데이터 보호
- [ ] LocalStorage에 API Key 안전하게 저장
- [ ] RAW 값은 명시적 요청 시에만 표시
- [ ] 자동 새로고침 시 RAW 값 자동 노출 없음

---

## 브라우저 호환성 테스트

- [ ] Chrome (최신 버전)
- [ ] Firefox (최신 버전)
- [ ] Safari (최신 버전)
- [ ] Edge (최신 버전)
- [ ] Mobile Safari (iOS)
- [ ] Chrome Mobile (Android)

---

## 통합 테스트

### 시나리오: 운영자의 일반적인 워크플로우

1. [ ] 대시보드 로그인 (Admin 역할)
2. [ ] 센서 모니터링 테이블에서 센서 데이터 확인
3. [ ] 이상 징후 발견 (예: DM-FT03 scaled_value 높음)
4. [ ] 해당 행의 "🔓 RAW" 버튼 클릭
5. [ ] 모달에서 RAW 값 확인 (예: 206.795)
6. [ ] 클립보드 복사하여 노트에 기록
7. [ ] 모달 닫기
8. [ ] "RAW 조회" 탭으로 이동
9. [ ] DM-FT03 센서 선택
10. [ ] 최근 20개 조회
11. [ ] 테이블에서 패턴 분석
12. [ ] 필요한 행 데이터 복사
13. [ ] 정상 동작 확인 후 대시보드 종료

---

## 자동화 테스트 (선택적)

### Unit Tests

```typescript
// 예시: revealApi.test.ts
describe('revealByNonce', () => {
  it('should fetch RAW value successfully', async () => {
    const result = await revealByNonce('DM-FT03', 'nonce123', 'api_key');
    expect(result.sensor).toBe('DM-FT03');
    expect(result.raw_value).toBeGreaterThan(0);
  });

  it('should throw 403 on invalid API key', async () => {
    await expect(
      revealByNonce('DM-FT03', 'nonce123', 'invalid_key')
    ).rejects.toThrow(RevealApiError);
  });
});
```

### Component Tests

```typescript
// 예시: SensorTable.test.tsx
describe('SensorTable', () => {
  it('should show Reveal button for admin users', () => {
    const { getByText } = render(<SensorTable data={mockData} />);
    expect(getByText('🔓 RAW')).toBeInTheDocument();
  });

  it('should hide Reveal button for viewer users', () => {
    // Set user role to VIEWER
    const { queryByText } = render(<SensorTable data={mockData} />);
    expect(queryByText('🔓 RAW')).not.toBeInTheDocument();
  });
});
```

---

## 최종 승인 체크리스트

- [ ] 모든 테스트 시나리오 통과
- [ ] 브라우저 호환성 확인
- [ ] 성능 최적화 확인 (API 호출 최소화)
- [ ] 보안 체크리스트 통과
- [ ] 코드 리뷰 완료
- [ ] 문서화 완료 (README_RAW_VIEWER.md)
- [ ] 사용자 가이드 작성 완료
- [ ] Production 환경 배포 준비 완료

---

**테스트 완료일**: ___________
**테스터**: ___________
**승인자**: ___________
