# Docker-based Syslog Collector

## 1. Overview

Docker 기반의 TCP/UDP 로그 수집 서버를 구축하고, 수집된 보안 로그를 기존 Log Parser & Normalizer와 연동하여 공통 이벤트 스키마로 변환하는 프로젝트입니다.

SIEM의 로그 수집, 저장, 파싱 및 정규화 과정을 구현하고, 컨테이너 보안 설정과 데이터 영속성을 적용했습니다.

## 2. Key Features

- TCP/UDP 기반 로그 수집
- Python Socket 기반 네트워크 통신
- 멀티스레드 기반 동시 로그 처리
- Thread Lock 기반 동시 파일 쓰기 제어
- JSONL 기반 원본 로그 저장
- 메시지 크기 및 인코딩 검증
- Docker Compose 기반 실행 환경 구축
- Docker Volume 기반 데이터 영속성 확보
- Non-root 사용자 기반 컨테이너 실행
- 컨테이너 권한 및 리소스 제한
- 기존 로그 정규화 엔진 재사용
- CSV 및 JSON 기반 정규화 결과 출력

## 3. Architecture

```text
Firewall / VPN / Linux (Simulated)
                |
          TCP / UDP 5514
                |
       Docker Syslog Collector
                |
         JSONL Log Storage
                |
         Docker Named Volume
                |
          Local Log Export
                |
            Processor
                |
      Log Parser & Normalizer
                |
       Normalized CSV / JSON
```

## 4. Technology Stack

| Category | Technology |
|---|---|
| Language | Python 3.13 |
| Network | TCP, UDP, Socket |
| Concurrency | Threading, Lock |
| Container | Docker, Docker Compose |
| Storage | Docker Volume, JSONL |
| Data Processing | CSV, JSON, Regex |
| Testing | unittest, Mock, Socket |
| Version Control | Git, GitHub |

## 5. Project Structure

```text
syslog-collector/
├── collector.py
├── sender.py
├── processor.py
├── Dockerfile
├── docker-compose.yml
├── .dockerignore
├── README.md
├── data/
│   ├── syslog.jsonl
│   └── docker_syslog.jsonl
├── output/
│   ├── normalized_syslog.csv
│   └── normalized_syslog.json
└── tests/
    └── test_collector.py
```

data 및 output 내부의 수집 결과는 실행 시 생성되며 Git 관리 대상에서 제외합니다.

## 6. Container Security

| Security Control | Description |
|---|---|
| Non-root User | UID/GID 10001 기반 실행 |
| Localhost Binding | 호스트 외부 네트워크 노출 제한 |
| Read-only Filesystem | 컨테이너 루트 파일시스템 변경 제한 |
| Capability Drop | Linux Capability 제거 |
| No New Privileges | 추가 권한 획득 제한 |
| Memory Limit | 256MB 메모리 제한 |
| CPU Limit | 0.5 CPU 제한 |
| PID Limit | 프로세스 및 스레드 수 제한 |
| Named Volume | 수집 데이터 영속성 확보 |

## 7. Getting Started

### Requirements

- Python 3.13
- Docker
- Docker Compose
- 기존 log-parser-normalizer 프로젝트

### Start Collector

```bash
docker compose up -d --build
```

### Check Container

```bash
docker compose ps
docker compose logs
```

### Send Sample Logs

```bash
python sender.py
```

### Check Collected Events

```bash
docker compose exec syslog-collector wc -l /app/data/syslog.jsonl
```

### Export Collected Logs

```bash
docker compose cp syslog-collector:/app/data/syslog.jsonl ./data/docker_syslog.jsonl
```

### Normalize Logs

```bash
python processor.py
```

### Stop Collector

```bash
docker compose down
```

## 8. Normalized Event Schema

기존 로그 정규화 스키마 12개에 수집 메타데이터 4개를 추가하여 총 16개 필드로 구성했습니다.

| Field | Description |
|---|---|
| received_at | 로그 수집 시간 |
| source_ip | 수집 서버에서 확인한 송신 IP |
| source_port | 송신 포트 |
| protocol | TCP 또는 UDP |
| timestamp | 이벤트 발생 시간 |
| log_type | 로그 유형 |
| hostname | 호스트명 |
| src_ip | 이벤트 출발지 IP |
| dst_ip | 이벤트 목적지 IP |
| src_port | 이벤트 출발지 포트 |
| dst_port | 이벤트 목적지 포트 |
| username | 사용자 계정 |
| action | 정규화된 행위 |
| original_action | 원본 행위 |
| auth_method | 인증 방식 |
| raw_log | 원본 로그 |

## 9. Sample Results

최초 가상 로그 전송 1회 기준의 정상 처리 결과입니다.

| Metric | Result |
|---|---:|
| Total Events | 6 |
| TCP Events | 3 |
| UDP Events | 3 |
| Firewall Events | 2 |
| VPN Events | 2 |
| Linux Authentication Events | 2 |
| Normalized Events | 6 |
| Failed Events | 0 |
| Normalization Success Rate | 100% |
| Normalized Fields | 16 |

실제 운영 환경의 처리 성능이 아닌 가상 데이터 기반 기능 검증 결과입니다.

## 10. Testing

```bash
python -m unittest discover -s tests -v
```

| Test Category | Test Cases |
|---|---:|
| Collector Unit Tests | 12 |
| Processor Tests | 8 |
| Network Integration Tests | 3 |
| Total | 23 |

주요 검증 항목:

- 정상 및 비정상 메시지 처리
- 메시지 크기 제한
- 인코딩 오류 처리
- 파일 저장 오류 처리
- 멀티스레드 동시 파일 쓰기
- TCP/UDP 소켓 통신
- TCP 복수 메시지 처리
- 기존 정규화 엔진 연동
- 수집 메타데이터 유지
- 정규화 스키마 검증

Docker Volume 영속성과 Non-root 사용자 실행은 별도의 수동 테스트로 검증합니다.

## 11. Security Considerations

- 모든 테스트 로그는 가상 데이터로 구성합니다.
- 실제 기업의 보안 로그 및 내부 정보를 사용하지 않습니다.
- 수집 로그와 정규화 결과는 Git 관리 대상에서 제외합니다.
- 외부 네트워크에 수집 포트를 공개하지 않습니다.
- 최소 권한 원칙을 적용하여 컨테이너를 실행합니다.

## 12. Limitations

- 전체 RFC Syslog 표준을 지원하지 않는 학습용 수집기
- TCP 줄바꿈 기반 메시지 구분 방식 사용
- TLS 및 송신 장비 인증 미지원
- UDP 전송 과정에서 로그 유실 가능
- 로그 파일 자동 로테이션 미지원
- Docker 네트워크 환경에 따른 송신 IP 변경 가능
- 실시간 정규화 대신 배치 처리 방식 사용
- 중복 제거 및 증분 처리 미지원
- 대규모 로그 부하 및 장시간 안정성 검증 미수행

## 13. Future Improvements

- RFC 3164 및 RFC 5424 지원
- TLS 기반 Syslog 수집
- 로그 로테이션 및 보존 정책
- Kafka 기반 로그 스트리밍
- 실시간 로그 정규화
- 증분 처리 및 중복 제거
- 수집 상태 모니터링
- EPS 기반 성능 테스트
- REST API 연동

## 14. License

MIT License