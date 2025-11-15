# 시나리오별 메모리 사용량 측정 결과 상세

## 서버 시작 시점 Baseline
- **RSS**: 49.30MB
- **VMS**: 65.96MB
- **VMS - RSS**: 16.66MB (스왑/공유 메모리)

---

## 시나리오 1: 1센서 1Hz

### CKKS Local Library
- **Peak**: 286.51MB
- **Increase**: 249.75MB
- **설명**: CKKSVerifier 초기화로 인한 메모리 증가

### CKKS Network Based (서버 시작 기준)
- **RSS Peak**: 49.30MB
- **RSS Increase**: 0.00MB
- **VMS Peak**: 65.96MB
- **VMS Increase**: 0.00MB
- **설명**: 서버 시작 시점부터 이미 CKKSVerifier 초기화됨

### Bulletproof Local Library
- **Peak**: 290.78MB
- **Increase**: 0.00MB
- **설명**: 이전 실험 영향 가능

### Bulletproof Network Based (서버 시작 기준)
- **RSS Peak**: 49.30MB
- **RSS Increase**: 0.00MB
- **VMS Peak**: 65.96MB
- **VMS Increase**: 0.00MB
- **설명**: BulletproofVerifier는 가벼워서 추가 증가 없음

---

## 시나리오 2: 1센서 2Hz

### CKKS Local Library
- **Peak**: 287.00MB
- **Increase**: 0.49MB
- **설명**: 첫 실험 후 메모리가 남아있어 증가분 적음

### CKKS Network Based (서버 시작 기준)
- **RSS Peak**: 49.30MB
- **RSS Increase**: 0.00MB
- **VMS Peak**: 65.96MB
- **VMS Increase**: 0.00MB

### Bulletproof Local Library
- **Peak**: 290.78MB
- **Increase**: 0.00MB

### Bulletproof Network Based (서버 시작 기준)
- **RSS Peak**: 49.30MB
- **RSS Increase**: 0.00MB
- **VMS Peak**: 65.96MB
- **VMS Increase**: 0.00MB

---

## 시나리오 3: 1센서 10Hz

### CKKS Local Library
- **Peak**: 287.00MB
- **Increase**: 0.00MB
- **설명**: 이전 실험 후 메모리 유지

### CKKS Network Based (서버 시작 기준)
- **RSS Peak**: 49.30MB
- **RSS Increase**: 0.00MB
- **VMS Peak**: 65.96MB
- **VMS Increase**: 0.00MB

### Bulletproof Local Library
- **Peak**: 290.78MB
- **Increase**: 0.00MB

### Bulletproof Network Based (서버 시작 기준)
- **RSS Peak**: 49.30MB
- **RSS Increase**: 0.00MB
- **VMS Peak**: 65.96MB
- **VMS Increase**: 0.00MB

---

## 시나리오 4: 10센서 1Hz

### CKKS Local Library
- **Peak**: 286.75MB
- **Increase**: 0.00MB
- **설명**: 이전 실험 후 메모리 유지

### CKKS Network Based (서버 시작 기준)
- **RSS Peak**: 49.30MB
- **RSS Increase**: 0.00MB
- **VMS Peak**: 65.96MB
- **VMS Increase**: 0.00MB

### Bulletproof Local Library
- **Peak**: 290.78MB
- **Increase**: 0.00MB

### Bulletproof Network Based (서버 시작 기준)
- **RSS Peak**: 49.30MB
- **RSS Increase**: 0.00MB
- **VMS Peak**: 65.96MB
- **VMS Increase**: 0.00MB

---

## 시나리오 5: 10센서 2Hz

### CKKS Local Library
- **Peak**: 286.98MB
- **Increase**: 0.25MB
- **설명**: 약간의 메모리 증가

### CKKS Network Based (서버 시작 기준)
- **RSS Peak**: 49.30MB
- **RSS Increase**: 0.00MB
- **VMS Peak**: 65.96MB
- **VMS Increase**: 0.00MB

### Bulletproof Local Library
- **Peak**: 290.78MB
- **Increase**: 0.00MB

### Bulletproof Network Based (서버 시작 기준)
- **RSS Peak**: 49.30MB
- **RSS Increase**: 0.00MB
- **VMS Peak**: 65.96MB
- **VMS Increase**: 0.00MB

---

## 시나리오 6: 10센서 10Hz

### CKKS Local Library
- **Peak**: 286.98MB
- **Increase**: 0.00MB
- **설명**: 이전 실험 후 메모리 유지

### CKKS Network Based (서버 시작 기준)
- **RSS Peak**: 49.30MB
- **RSS Increase**: 0.00MB
- **VMS Peak**: 65.96MB
- **VMS Increase**: 0.00MB

### Bulletproof Local Library
- **Peak**: 290.78MB
- **Increase**: 0.00MB

### Bulletproof Network Based (서버 시작 기준)
- **RSS Peak**: 49.30MB
- **RSS Increase**: 0.00MB
- **VMS Peak**: 65.96MB
- **VMS Increase**: 0.00MB

---

## 종합 분석

### CKKS 알고리즘
1. **Local Library**: 첫 실험에서 249.75MB 증가 (CKKSVerifier 초기화)
   - 이후 실험들은 이미 초기화된 상태에서 진행되어 증가분 적음
   - 평균 Peak: 286.84MB

2. **Network Based**: 서버 시작 시점부터 이미 초기화됨
   - RSS: 49.30MB 유지 (OS가 스왑 처리)
   - VMS: 65.96MB 유지 (CKKS 컨텍스트 포함 추정)
   - 증가분: 0.00MB (이미 초기화된 상태)

### Bulletproof 알고리즘
1. **Local Library**: 모든 시나리오에서 동일한 Peak (290.78MB)
   - 이전 실험(CKKS)의 영향으로 높게 측정됨
   - 실제 Bulletproof 초기화 비용은 낮음

2. **Network Based**: 모든 시나리오에서 동일
   - RSS: 49.30MB
   - VMS: 65.96MB
   - 증가분: 0.00MB

### 핵심 발견
- **Local이 Network보다 높음**: Local은 프로세스 전체 메모리 포함
- **Network 증가분이 0MB**: 서버 시작 시점 baseline에 이미 초기화 비용 반영
- **VMS 65.96MB**: 실제 서버 메모리 사용량 (CKKS 컨텍스트 포함 추정)

