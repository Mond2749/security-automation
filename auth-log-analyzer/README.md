<<<<<<< HEAD
# Auth Log Analyzer

Python 기반 인증 로그 이상 행위 탐지 및 분석 자동화 도구

## 1. 프로젝트 개요

SIEM 환경에서 활용되는 인증 로그 기반 이상 행위 탐지 정책을
Python으로 구현한 보안 자동화 프로젝트입니다.

인증 로그를 분석하여 반복 로그인 실패 및 계정 침해 의심
행위를 탐지하고, 분석 결과를 표준화된 CSV 형식으로 제공합니다.

## 2. 개발 목적

- SIEM 기반 이상 행위 탐지 정책의 Python 구현
- Sliding Window 기반 실시간 탐지 방식의 개념 구현
- 인증 이벤트 간 상관분석 로직 구현
- 탐지 결과 표준화 및 분석 자동화
- 단위 테스트 기반 탐지 정책 검증

## 3. 기술 스택

- Python 3.13
- CSV
- Collections
- Datetime
- Pathlib
- Unittest
- Git / GitHub

외부 라이브러리 없이 Python 표준 라이브러리만 사용합니다.

## 4. 주요 탐지 정책

| 탐지 정책 | 탐지 조건 | 위험도 |
|---|---|---|
| Brute Force | 동일 IP 5분 이내 5회 이상 실패 | HIGH |
| Account Attack | 동일 계정 5분 이내 5회 이상 실패 | HIGH |
| Success After Failures | 동일 IP 및 계정의 5분 이내 5회 이상 실패 후 성공 | CRITICAL |

## 5. 주요 구현 기능

- CSV 인증 로그 파싱
- 이벤트 시간순 정렬
- Sliding Window 기반 반복 실패 탐지
- IP 및 사용자 계정 기반 이벤트 집계
- 복합 키 기반 이벤트 상관분석
- 중복 탐지 방지
- 탐지 이벤트 필드 표준화
- CSV 분석 결과 자동 저장
- 단위 테스트를 통한 탐지 로직 검증

## 6. 데이터 처리 흐름

    CSV Authentication Logs
              |
         Log Parsing
              |
       Event Time Sorting
              |
       Detection Engine
              |
       Event Correlation
              |
      Alert Normalization
              |
        CSV Export

## 7. 프로젝트 구조

    auth-log-analyzer/
    ├── analyzer.py
    ├── README.md
    ├── data/
    │   └── sample_auth.csv
    ├── tests/
    │   └── test_analyzer.py
    └── output/
        └── alerts.csv (실행 시 자동 생성)

## 8. 실행 방법

    python analyzer.py

## 9. 실행 결과 예시

    Total logs: 8
    Total alerts: 3

    [HIGH] Brute Force
    [HIGH] Account Attack
    [CRITICAL] Success After Failures

탐지 결과는 output/alerts.csv에 저장됩니다.

## 10. 테스트

    python -m unittest discover -s tests -v

검증 항목:

- 정상 로그인
- 탐지 임계치 미만
- 동일 IP 반복 실패
- 동일 계정 반복 실패
- 탐지 시간 범위 초과
- 반복 실패 이후 성공
- 중복 탐지 방지
- 빈 로그 처리

## 11. 향후 개선 방향

- 비정상 로그 예외 처리
- 탐지 정책 외부 설정 파일 관리
- JSON 형식 결과 출력
- MITRE ATT&CK 탐지 정책 매핑
- REST API 기반 외부 시스템 연동
- 실시간 로그 수집 및 분석

## 12. 참고 사항

본 프로젝트는 개인 학습 및 보안 기술 검증을 목적으로
개발되었습니다.

모든 인증 로그는 가상 데이터이며 실제 기업의 로그,
사용자 정보 및 내부 보안 정책을 포함하지 않습니다.

탐지 임계치와 위험도는 학습용으로 설정되었으며,
실제 공격이나 계정 침해를 확정하지 않습니다.

현재 버전은 CSV 기반 배치 분석 방식입니다.

## License

MIT License
=======
# Auth Log Analyzer

Python 기반 인증 로그 이상 행위 탐지 및 분석 자동화 도구

## 1. 프로젝트 개요

SIEM 환경에서 활용되는 인증 로그 기반 이상 행위 탐지 정책을
Python으로 구현한 보안 자동화 프로젝트입니다.

인증 로그를 분석하여 반복 로그인 실패 및 계정 침해 의심
행위를 탐지하고, 분석 결과를 표준화된 CSV 형식으로 제공합니다.

## 2. 개발 목적

- SIEM 기반 이상 행위 탐지 정책의 Python 구현
- Sliding Window 기반 실시간 탐지 방식의 개념 구현
- 인증 이벤트 간 상관분석 로직 구현
- 탐지 결과 표준화 및 분석 자동화
- 단위 테스트 기반 탐지 정책 검증

## 3. 기술 스택

- Python 3.13
- CSV
- Collections
- Datetime
- Pathlib
- Unittest
- Git / GitHub

외부 라이브러리 없이 Python 표준 라이브러리만 사용합니다.

## 4. 주요 탐지 정책

| 탐지 정책 | 탐지 조건 | 위험도 |
|---|---|---|
| Brute Force | 동일 IP 5분 이내 5회 이상 실패 | HIGH |
| Account Attack | 동일 계정 5분 이내 5회 이상 실패 | HIGH |
| Success After Failures | 동일 IP 및 계정의 5분 이내 5회 이상 실패 후 성공 | CRITICAL |

## 5. 주요 구현 기능

- CSV 인증 로그 파싱
- 이벤트 시간순 정렬
- Sliding Window 기반 반복 실패 탐지
- IP 및 사용자 계정 기반 이벤트 집계
- 복합 키 기반 이벤트 상관분석
- 중복 탐지 방지
- 탐지 이벤트 필드 표준화
- CSV 분석 결과 자동 저장
- 단위 테스트를 통한 탐지 로직 검증

## 6. 데이터 처리 흐름

    CSV Authentication Logs
              |
         Log Parsing
              |
       Event Time Sorting
              |
       Detection Engine
              |
       Event Correlation
              |
      Alert Normalization
              |
        CSV Export

## 7. 프로젝트 구조

    auth-log-analyzer/
    ├── analyzer.py
    ├── README.md
    ├── data/
    │   └── sample_auth.csv
    ├── tests/
    │   └── test_analyzer.py
    └── output/
        └── alerts.csv (실행 시 자동 생성)

## 8. 실행 방법

    python analyzer.py

## 9. 실행 결과 예시

    Total logs: 8
    Total alerts: 3

    [HIGH] Brute Force
    [HIGH] Account Attack
    [CRITICAL] Success After Failures

탐지 결과는 output/alerts.csv에 저장됩니다.

## 10. 테스트

    python -m unittest discover -s tests -v

검증 항목:

- 정상 로그인
- 탐지 임계치 미만
- 동일 IP 반복 실패
- 동일 계정 반복 실패
- 탐지 시간 범위 초과
- 반복 실패 이후 성공
- 중복 탐지 방지
- 빈 로그 처리

## 11. 향후 개선 방향

- 비정상 로그 예외 처리
- 탐지 정책 외부 설정 파일 관리
- JSON 형식 결과 출력
- MITRE ATT&CK 탐지 정책 매핑
- REST API 기반 외부 시스템 연동
- 실시간 로그 수집 및 분석

## 12. 참고 사항

본 프로젝트는 개인 학습 및 보안 기술 검증을 목적으로
개발되었습니다.

모든 인증 로그는 가상 데이터이며 실제 기업의 로그,
사용자 정보 및 내부 보안 정책을 포함하지 않습니다.

탐지 임계치와 위험도는 학습용으로 설정되었으며,
실제 공격이나 계정 침해를 확정하지 않습니다.

현재 버전은 CSV 기반 배치 분석 방식입니다.

## License

MIT License
>>>>>>> be82f69 (feat: implement IP threat intelligence analyzer)
