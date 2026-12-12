# Log Parser & Normalizer

Python 기반 이기종 보안 로그 파싱 및 정규화 엔진

## 1. 프로젝트 개요

방화벽, SSL VPN, Linux 인증 로그 등 서로 다른 형식의 보안 로그를 분석하고 공통 데이터 스키마로 변환하는 프로젝트입니다.

SIEM 환경에서 수행하는 로그 파싱, 필드 추출, 이벤트 정규화 개념을 Python으로 구현하여 이기종 보안 데이터의 통합 분석 기반을 구성했습니다.

## 2. 주요 기능

- 방화벽, VPN, Linux 인증 로그 파싱
- 정규표현식 기반 로그 유형 자동 식별
- Named Group 기반 필드 추출
- 공통 데이터 스키마 정규화
- ISO 8601 기반 이벤트 시간 표준화
- KST 시간대 적용
- IPv4 및 IPv6 주소 유효성 검증
- 네트워크 포트 번호 유효성 검증
- 장비별 Action 표준화
- 원본 Action 및 로그 보존
- CSV 및 JSON 파일 출력
- Logging 기반 실행 상태 및 오류 기록
- 단위 테스트 기반 기능 검증

## 3. 시스템 아키텍처

```text
Firewall Logs ──────┐
VPN Logs ───────────┼──► Log Parser Engine
Linux Auth Logs ────┘          │
                               ▼
                       Field Extraction
                               │
                               ▼
                       Data Validation
                               │
                               ▼
                       Log Normalization
                               │
                    ┌──────────┴──────────┐
                    ▼                     ▼
              Normalized CSV       Normalized JSON
```

## 4. 지원 로그 유형

| Log Type | Description |
|---|---|
| FIREWALL | 방화벽 네트워크 접근 로그 |
| VPN | SSL VPN 사용자 접근 로그 |
| LINUX_AUTH | Linux SSH 인증 로그 |

실제 기업 내부 로그가 아닌 가상 보안 로그를 사용합니다.

## 5. 공통 정규화 스키마

| Field | Description |
|---|---|
| timestamp | 표준화된 이벤트 시간 |
| log_type | 로그 유형 |
| hostname | 장비 호스트명 |
| src_ip | 출발지 IP |
| dst_ip | 목적지 IP |
| src_port | 출발지 포트 |
| dst_port | 목적지 포트 |
| username | 사용자 계정 |
| action | 정규화된 행위 |
| original_action | 원본 행위 |
| auth_method | 인증 방식 |
| raw_log | 원본 로그 |

원본 로그에 존재하지 않는 필드는 None으로 처리합니다.

## 6. Action 정규화 정책

| Log Type | Original Action | Normalized Action |
|---|---|---|
| FIREWALL | accept | allow |
| FIREWALL | deny | deny |
| FIREWALL | drop | deny |
| VPN | Network_Access | allow |
| VPN | Logon_Deny | deny |
| VPN | Redirect_Deny | deny |
| LINUX_AUTH | Accepted | allow |
| LINUX_AUTH | Failed | deny |
| Common | Unsupported Action | unknown |

정규화 과정에서 세부 이벤트 의미가 손실되지 않도록 original_action 필드를 별도로 보존합니다.

## 7. 정규화 결과 예시

```json
{
    "timestamp": "2026-12-12T10:00:00+09:00",
    "log_type": "FIREWALL",
    "hostname": null,
    "src_ip": "192.0.2.10",
    "dst_ip": "198.51.100.20",
    "src_port": null,
    "dst_port": 443,
    "username": null,
    "action": "allow",
    "original_action": "accept",
    "auth_method": null,
    "raw_log": "date=2026-12-12 time=10:00:00 srcip=192.0.2.10 dstip=198.51.100.20 dstport=443 action=accept"
}
```

## 8. 기술 스택

| Technology | Description |
|---|---|
| Python | 로그 파싱 및 정규화 엔진 |
| re | 정규표현식 기반 필드 추출 |
| datetime | 이벤트 시간 표준화 |
| ipaddress | IP 주소 유효성 검증 |
| logging | 실행 상태 및 오류 기록 |
| csv | CSV 파일 생성 |
| json | JSON 파일 생성 |
| pathlib | 파일 및 경로 관리 |
| collections.Counter | 로그 통계 집계 |
| unittest | 기능 및 예외 처리 검증 |
| tempfile | 독립적인 파일 테스트 |

## 9. 프로젝트 구조

```text
log-parser-normalizer/
├── data/
│   ├── firewall.log
│   ├── vpn.log
│   └── linux_auth.log
├── tests/
│   └── test_parser.py
├── output/
│   ├── normalized_logs.csv
│   └── normalized_logs.json
├── parser.py
└── README.md
```

output 디렉터리는 프로그램 실행 시 자동으로 생성됩니다.

## 10. 실행 방법

```bash
cd log-parser-normalizer
python parser.py
```

Python 표준 라이브러리만 사용하므로 별도의 외부 라이브러리 설치가 필요하지 않습니다.

정규화 결과는 다음 경로에 저장됩니다.

```text
output/normalized_logs.csv
output/normalized_logs.json
```

## 11. 샘플 데이터 분석 결과

| Metric | Result |
|---|---:|
| Total Logs | 15 |
| Parsed Logs | 13 |
| Failed Logs | 2 |
| File Errors | 0 |
| Parsing Success Rate | 86.67% |
| Supported Log Types | 3 |
| Normalized Fields | 12 |
| Unit Test Cases | 26 |

파싱 실패 2건은 잘못된 IP 주소와 지원하지 않는 로그 형식을 검증하기 위해 의도적으로 포함한 테스트 데이터입니다.

위 수치는 가상 테스트 데이터 기준이며 실제 운영 환경의 파싱 성능을 의미하지 않습니다.

## 12. 테스트

```bash
python -m unittest discover -s tests -v
```

총 26개의 단위 테스트를 구성했습니다.

| Test Category | Description |
|---|---|
| Log Parsing | 로그 유형별 파싱 검증 |
| Action Normalization | 행위 표준화 검증 |
| Timestamp | 날짜 및 시간대 검증 |
| IP Validation | IPv4 및 IPv6 검증 |
| Port Validation | 네트워크 포트 검증 |
| Schema Validation | 공통 필드 구조 검증 |
| Error Handling | 비정상 로그 및 인코딩 오류 검증 |
| CSV Export | CSV 파일 생성 검증 |
| JSON Export | JSON 파일 생성 및 자료형 검증 |

## 13. 보안 설계

- 실제 기업 내부 로그 및 고객 개인정보 미사용
- 문서화용 IP 주소 기반 가상 데이터 사용
- IP 주소 및 포트 번호 유효성 검증
- 지원하지 않는 로그 형식 식별
- 파일 처리 오류 및 파싱 실패 기록
- 원본 Action 및 로그 보존
- 생성된 분석 결과 파일 Git 추적 제외

## 14. 제한 사항

- 지정된 가상 로그 형식 및 필드 순서만 지원
- Linux 인증 로그의 기준 연도는 2026년으로 고정
- 입력 로그의 시간대를 KST로 가정
- Splunk CIM 및 QRadar DSM 공식 스키마와 직접 호환되지 않음
- 실시간 로그 수집 미지원
- 대용량 로그 스트리밍 처리 미지원
- CSV 수식 삽입 방어 미구현
- 파싱 실패 로그 별도 저장 미지원
- 원본 로그에 대한 개인정보 마스킹 미지원
- 실행 시 기존 출력 파일 덮어쓰기

## 15. 향후 개선 방향

- 제조사별 로그 파서 확장
- 설정 파일 기반 파싱 정책 관리
- Splunk CIM 기반 필드 매핑
- CEF 및 LEEF 로그 형식 지원
- 파싱 실패 로그 별도 관리
- 개인정보 마스킹 연동
- Docker 기반 Syslog 수집기 연동
- Kafka 기반 로그 스트리밍 처리
- Elasticsearch 및 SIEM 연동
- 실시간 보안 데이터 파이프라인 구축

## License

MIT License