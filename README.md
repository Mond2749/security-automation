# Security Automation Portfolio

Python 기반 정보보안 운영 및 보안 자동화 프로젝트

## Overview

SIEM, DLP, Threat Intelligence 등 정보보안 운영 경험을 기반으로 보안 데이터 분석, 위협 탐지, 개인정보 보호, 로그 정규화 및 반복적인 보안 운영 업무의 자동화를 구현하는 개인 프로젝트입니다.

개별 보안 기능의 구현을 시작으로 로그 수집, 데이터 분석, API 연동, 시각화 및 통합 보안 자동화 플랫폼 구축을 목표로 합니다.

## Core Competencies

- Security Information and Event Management (SIEM)
- Security Log Analysis & Threat Detection
- Log Parsing & Normalization
- Data Loss Prevention (DLP)
- Threat Intelligence & REST API Integration
- Python-based Security Automation
- Security Monitoring & Reporting

## Projects

| Project | Description | Status |
|---|---|---|
| [01. Authentication Log Analyzer](./auth-log-analyzer) | 인증 로그 기반 이상 접근 및 반복 로그인 실패 탐지 | Completed |
| [02. IP Threat Intelligence](./ip-threat-intelligence) | 외부 위협 인텔리전스 API 연동 및 IP 위험도 분석 | Completed |
| [03. Sensitive Data Scanner](./sensitive-data-scanner) | 개인정보 패턴 탐지, 유효성 검증 및 마스킹 | Completed |
| [04. Security Report Generator](./security-report-generator) | SIEM, Threat Intelligence, DLP 통합 보안 보고서 생성 | Completed |
| [05. Log Parser & Normalizer](./log-parser-normalizer) | 이기종 보안 로그 파싱, 필드 추출 및 데이터 정규화 | Completed |

## Integrated Security Architecture

```text
Authentication Logs ──► SIEM Detection ─────────┐
                                                │
IP Addresses ─────────► Threat Intelligence ────┤
                                                │
Documents ────────────► DLP Scanner ────────────┤
                                                │
                                                ▼
                                  Security Report Generator
                                                │
                                                ▼
                                    Integrated HTML Report


Firewall Logs ────────┐
VPN Logs ─────────────┼──► Log Parser & Normalizer
Linux Auth Logs ──────┘              │
                                     ▼
                            Normalized CSV / JSON
```

현재 통합 보고서는 01~03번 프로젝트의 분석 결과를 연동합니다.

05번 로그 정규화 엔진은 독립적으로 동작하며, 향후 로그 수집 및 위협 탐지 파이프라인과 연동할 예정입니다.

## Sample Security Report

![Security Monitoring Report](./security-report-generator/docs/sample_report.png)

## Technical Stack

| Category | Technology |
|---|---|
| Language | Python |
| Data Processing | CSV, JSON, Regular Expression |
| Log Processing | Log Parsing, Field Extraction, Normalization |
| API Integration | REST API, Requests |
| Threat Intelligence | AbuseIPDB |
| Security | Pattern Detection, Data Masking, Input Validation |
| Network | IPv4, IPv6, Port Validation |
| Monitoring | Logging, Exception Handling |
| Reporting | HTML, CSS |
| Testing | unittest, Mock |
| Development | Git, GitHub, VS Code |

## Project Metrics

| Metric | Result |
|---|---:|
| Completed Projects | 5 |
| Unit Test Cases | 84 |
| Integrated Report Data Sources | 3 |
| Supported Sample Log Types | 3 |
| Normalized Log Fields | 12 |

## Development Roadmap

### Phase 1. Security Automation Fundamentals

- [x] Authentication Log Analyzer
- [x] IP Threat Intelligence
- [x] Sensitive Data Scanner
- [x] Security Report Generator
- [x] Log Parser & Normalizer

### Phase 2. Security Infrastructure & API

- [ ] Docker-based Syslog Collector
- [ ] Security REST API
- [ ] Security Monitoring Dashboard

### Phase 3. Cloud Security Automation

- [ ] AWS CloudTrail Analyzer
- [ ] AWS IAM Security Auditor

### Phase 4. Integrated Security Automation

- [ ] MITRE ATT&CK Mapping
- [ ] Mini SOAR Platform

## Security Principles

- 실제 기업 내부 데이터 및 고객 개인정보 미사용
- 가상 테스트 데이터 기반 기능 검증
- API Key 및 인증정보 환경변수 관리
- 개인정보 마스킹 및 민감정보 노출 방지
- 예외 처리 및 입력 데이터 검증
- 단위 테스트 기반 기능 검증
- 생성된 분석 결과 및 인증정보 Git 추적 제외

## Author

**SooYoung Jung (Mond2749)**

Information Security Operations & Security Automation

Professional Experience: SIEM · DLP · Security Monitoring

GitHub: https://github.com/Mond2749

## License

MIT License