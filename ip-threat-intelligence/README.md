# IP Threat Intelligence Analyzer

## 1. 프로젝트 개요

AbuseIPDB REST API를 활용하여 IP 주소의 위협 정보를 자동으로 수집하고, 위험도를 분류하는 Python 기반 보안 자동화 도구입니다.

SIEM에서 탐지된 IP 주소에 대한 반복적인 위협 정보 조회 업무를 자동화하고, 보안 이벤트 분석 및 침해사고 대응의 효율성을 높이는 것을 목적으로 개발했습니다.

## 2. 주요 기능

- CSV 기반 다수 IP 주소 자동 조회
- AbuseIPDB REST API 연동
- JSON 응답 파싱 및 데이터 정규화
- 위협 신뢰도 점수 기반 위험도 분류
- 중복 IP 제거 및 불필요한 API 호출 방지
- 사설 IP 및 유효하지 않은 IP 조회 제외
- 네트워크 오류, 인증 오류, API 호출 한도 초과 처리
- 환경변수 기반 API Key 관리
- CSV 분석 보고서 생성 및 위험도별 통계 집계
- Mock 기반 단위 테스트

## 3. 기술 스택

| 구분 | 기술 |
|---|---|
| Language | Python |
| Threat Intelligence | AbuseIPDB |
| API | REST API, JSON |
| HTTP Client | requests |
| Configuration | python-dotenv |
| Data Processing | csv, collections, ipaddress |
| Testing | unittest, unittest.mock |
| Version Control | Git, GitHub |

## 4. 데이터 처리 구조

CSV Input → IP Validation → Deduplication → Threat Intelligence API → Data Normalization → Risk Classification → CSV Report

## 5. 위험도 분류 기준

| Severity | Abuse Confidence Score |
|---|---|
| CRITICAL | 90~100 |
| HIGH | 70~89 |
| MEDIUM | 30~69 |
| LOW | 1~29 |
| INFO | 0 |

위험도 분류는 프로젝트 자체 정책이며, AbuseIPDB의 공식 위험도 등급은 아닙니다. 점수가 0인 경우에도 안전한 IP임을 보장하지 않습니다.

## 6. 프로젝트 구조

```text
ip-threat-intelligence/
├── analyzer.py
├── requirements.txt
├── .env.example
├── README.md
├── data/
│   └── sample_ips.csv
├── tests/
│   └── test_analyzer.py
└── output/
    └── threat_results.csv
```

output 디렉터리는 프로그램 실행 시 자동으로 생성됩니다.

## 7. 실행 방법

### 라이브러리 설치

```bash
python -m pip install -r requirements.txt
```

### 환경변수 설정

.env.example 파일을 참고하여 .env 파일을 생성합니다.

```dotenv
ABUSEIPDB_API_KEY=your_api_key_here
```

API Key는 AbuseIPDB에서 발급받을 수 있습니다.

### 프로그램 실행

```bash
python analyzer.py
```

### 단위 테스트 실행

```bash
python -m unittest discover -s tests -v
```

## 8. 테스트 및 검증

총 15개의 단위 테스트를 구성했습니다.

- 위험도 분류 및 경계값 검증
- 공개 IP, 사설 IP, 예약 IP 검증
- 잘못된 IP 주소 검증
- API 응답 데이터 정규화 검증
- 정상 API 응답 검증
- API 요청 타임아웃 검증
- API 인증 오류 검증
- API 호출 한도 초과 검증
- API Key 미설정 검증

Mock을 활용하여 실제 외부 API 호출 없이 API 응답과 오류 상황을 재현합니다.

## 9. 효율성 개선

샘플 데이터 9건을 기준으로 중복 IP 1건과 유효하지 않거나 공개 조회 대상이 아닌 IP 4건을 제외하여 API 요청 대상을 4건으로 감소시켰습니다.

| 구분 | 개선 전 | 개선 후 |
|---|---:|---:|
| API 요청 대상 | 9 | 4 |
| 불필요한 요청 대상 감소율 | - | 55.6% |

해당 수치는 샘플 데이터 기준 비교이며 실제 기업 운영 환경에서 측정한 성과는 아닙니다.

## 10. 보안 고려 사항

- API Key를 소스코드에 하드코딩하지 않음
- .env 파일 GitHub 업로드 제외
- 사설 IP 및 특수 목적 IP 외부 전송 방지
- API 요청 타임아웃 설정
- 인증 오류 및 API 호출 한도 초과 시 추가 조회 중단
- 공개 테스트 IP 및 가상 테스트 데이터 사용

## 11. 향후 개선 계획

- SIEM 탐지 결과 자동 연동
- Authentication Log Analyzer 프로젝트 연계
- 위협 정보 캐싱 및 조회 이력 관리
- API 재시도 및 Backoff 정책 구현
- 오류 이력 파일 저장
- 통합 테스트 및 CI/CD 적용
- 다중 Threat Intelligence 서비스 연동

## 12. License

MIT License