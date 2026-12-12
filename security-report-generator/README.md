# Security Report Generator

Python 기반 SIEM · Threat Intelligence · DLP 통합 보안 보고서 자동 생성 도구

## 1. 프로젝트 개요

개별 보안 분석 도구에서 생성된 데이터를 통합 수집하고, 위험도 및 탐지 유형별 통계를 집계하여 HTML 기반 보안 운영 보고서를 자동 생성하는 프로젝트입니다.

보안 운영 과정에서 발생하는 반복적인 데이터 취합 및 보고서 작성 업무를 자동화하고, 데이터 수집 상태와 분석 결과를 효율적으로 확인할 수 있도록 설계했습니다.

## 2. Sample Report

![Security Monitoring Report](./docs/sample_report.png)

## 3. 주요 기능

- SIEM 이상 접근 탐지 결과 수집
- Threat Intelligence IP 위험도 분석 결과 수집
- DLP 개인정보 탐지 결과 수집
- CSV 데이터 수집 및 필수 필드 검증
- 위험도 표준화 및 유형별 통계 집계
- HTML/CSS 기반 보안 보고서 자동 생성
- 데이터 소스별 수집 상태 확인
- 데이터 누락 및 파일 처리 오류 식별
- HTML 이스케이프 기반 XSS 방어
- 단위 테스트 기반 기능 검증

## 4. 시스템 아키텍처

```text
Authentication Log Analyzer
    └── alerts.csv
                    │
IP Threat Intelligence
    └── threat_results.csv
                    │
Sensitive Data Scanner
    └── findings.csv
                    │
                    ▼
Security Report Generator
    ├── Data Collection
    ├── Schema Validation
    ├── Severity Normalization
    ├── Statistical Aggregation
    └── HTML Report Generation
                    │
                    ▼
          security_report.html
```

## 5. 기술 스택

| Technology | Description |
|---|---|
| Python | 보안 보고서 생성 엔진 |
| csv | 분석 결과 데이터 수집 |
| pathlib | 파일 및 디렉터리 관리 |
| collections.Counter | 보안 통계 집계 |
| datetime | 보고서 생성 시간 관리 |
| string.Template | HTML 템플릿 변수 치환 |
| html.escape | HTML 삽입 공격 방어 |
| HTML/CSS | 보고서 시각화 |
| unittest | 기능 및 예외 처리 검증 |
| tempfile | 독립적인 파일 테스트 |

## 6. 프로젝트 구조

```text
security-report-generator/
├── docs/
│   └── sample_report.png
├── templates/
│   └── report.html
├── tests/
│   └── test_reporter.py
├── output/
│   └── security_report.html
├── reporter.py
└── README.md
```

## 7. 데이터 수집 상태

| Status | Description |
|---|---|
| OK | 정상 수집 |
| MISSING | 결과 파일 미존재 |
| INVALID_SCHEMA | 필수 필드 누락 |
| ERROR | 파일 읽기 또는 파싱 오류 |

데이터 수집 실패와 실제 탐지 0건을 구분하도록 설계했습니다.

데이터 수집 실패 시 보고서에 N/A 및 경고 메시지를 표시하여 분석 결과의 잘못된 해석을 방지합니다.

## 8. 실행 방법

먼저 아래 프로젝트를 실행하여 분석 결과 CSV 파일을 생성합니다.

- Authentication Log Analyzer
- IP Threat Intelligence
- Sensitive Data Scanner

이후 다음 명령어를 실행합니다.

```bash
cd security-report-generator
python reporter.py
```

생성된 보고서는 다음 경로에서 확인할 수 있습니다.

```text
output/security_report.html
```

Windows PowerShell 환경에서는 다음 명령어로 보고서를 열 수 있습니다.

```powershell
Start-Process .\output\security_report.html
```

보고서 생성기는 Python 표준 라이브러리만 사용하므로 별도의 외부 라이브러리 설치가 필요하지 않습니다.

## 9. 테스트

```bash
python -m unittest discover -s tests -v
```

총 17개의 단위 테스트를 구성했습니다.

| Test Category | Description |
|---|---|
| Data Collection | 정상 CSV 수집 검증 |
| Schema Validation | 필수 필드 검증 |
| Error Handling | 파일 누락 및 인코딩 오류 검증 |
| Severity | 위험도 표준화 검증 |
| Aggregation | 보안 통계 집계 검증 |
| HTML Generation | HTML 보고서 생성 검증 |
| Security | HTML 이스케이프 검증 |
| Data Availability | 데이터 누락 경고 검증 |

## 10. 샘플 데이터 분석 결과

| Metric | Result |
|---|---:|
| SIEM Alerts | 3 |
| Analyzed IPs | 4 |
| DLP Findings | 11 |
| Integrated Data Sources | 3 |
| Unit Tests | 17 |

위 결과는 가상 테스트 데이터 및 외부 API 조회 결과를 기준으로 합니다.

## 11. 보안 설계

- 실제 기업 내부 로그 및 고객 개인정보 미사용
- 집계 데이터 중심의 보고서 생성
- 외부 문자열 HTML 이스케이프 처리
- 데이터 수집 실패와 정상 탐지 0건 구분
- 외부 CDN 및 JavaScript 미사용
- 생성된 분석 결과 파일 Git 추적 제외

## 12. 제한 사항

- CSV 기반 배치 분석 방식
- 실시간 보안 모니터링 미지원
- 원본 분석 결과의 최신성 및 분석 기간 검증 미지원
- 개별 CSV 행에 대한 상세 유효성 검증 미지원
- 보고서 생성 시 기존 HTML 파일 덮어쓰기

## 13. 향후 개선 방향

- JSON 및 데이터베이스 연동
- 일간·주간·월간 보안 보고서 자동 생성
- 보안 이벤트 추세 분석
- PDF 보고서 생성
- 이메일 및 Microsoft Teams 알림 연동
- FastAPI 기반 보안 분석 API 연동
- 통합 보안 대시보드 구축
- Mini SOAR 플랫폼 연동

## License

MIT License