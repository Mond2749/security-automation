# Security Automation Portfolio

## Overview

정보보안 운영 경험을 기반으로 로그 수집, 정규화, 위협 탐지, 위협 인텔리전스, 개인정보 탐지 및 보안 보고서 자동화를 구현하는 프로젝트입니다.

SIEM 및 DLP 운영 과정에서 활용되는 주요 보안 기술을 Python과 오픈소스 기반으로 구현하고, 보안 데이터 처리 및 자동화 역량을 확장하는 것을 목표로 합니다.

## Core Competencies

- SIEM & Security Monitoring
- Security Log Collection & Normalization
- Threat Detection & Analysis
- Threat Intelligence Integration
- Data Loss Prevention
- Security Automation
- Container Security
- Security Reporting

## Projects

| No. | Project | Description | Status |
|---|---|---|---|
| 01 | [Authentication Log Analyzer](./auth-log-analyzer) | 인증 로그 기반 이상 접근 탐지 | Completed |
| 02 | [IP Threat Intelligence](./ip-threat-intelligence) | 외부 위협 인텔리전스 API 연동 | Completed |
| 03 | [Sensitive Data Scanner](./sensitive-data-scanner) | 개인정보 탐지 및 마스킹 | Completed |
| 04 | [Security Report Generator](./security-report-generator) | 통합 보안 보고서 자동 생성 | Completed |
| 05 | [Log Parser & Normalizer](./log-parser-normalizer) | 이기종 보안 로그 파싱 및 정규화 | Completed |
| 06 | [Docker-based Syslog Collector](./syslog-collector) | TCP/UDP 로그 수집 및 컨테이너 기반 처리 | Completed |

## Security Architecture

### Security Analysis & Reporting

```text
Authentication Logs
        |
Authentication Log Analyzer ------+
                                   |
IP Address                         |
        |                          |
IP Threat Intelligence ------------+--> Security Report
                                   |       Generator
Text Files                         |           |
        |                          |       HTML Report
Sensitive Data Scanner ------------+
```

### Log Collection & Normalization

```text
Firewall / VPN / Linux (Simulated)
                |
          TCP / UDP
                |
       Docker Syslog Collector
                |
         JSONL Log Storage
                |
          Docker Volume
                |
          Local Processor
                |
      Log Parser & Normalizer
                |
       Normalized CSV / JSON
```

두 파이프라인은 각각 구현되어 있으며, 향후 통합 보안 자동화 플랫폼으로 확장할 예정입니다.

## Sample Security Report

![Security Monitoring Report](./security-report-generator/docs/sample_report.png)

## Technology Stack

| Category | Technologies |
|---|---|
| Programming | Python |
| Data Processing | CSV, JSON, JSONL, Regex |
| Security Analytics | Sliding Window, Risk Classification |
| Threat Intelligence | AbuseIPDB, REST API |
| Data Protection | Pattern Matching, Masking, Luhn Algorithm |
| Network | TCP, UDP, Socket |
| Concurrency | Threading, Lock |
| Infrastructure | Docker, Docker Compose |
| Container Security | Non-root, Capability Drop, Resource Limits |
| Visualization | HTML, CSS |
| Testing | unittest, Mock, Integration Testing |
| Version Control | Git, GitHub |

## Project Metrics

| Metric | Value |
|---|---:|
| Completed Projects | 6 |
| Implemented Test Cases | 107 |
| Integrated Report Data Sources | 3 |
| Supported Sample Log Types | 3 |
| Supported Transport Protocols | 2 |
| Normalized Syslog Fields | 16 |
| Roadmap Progress | 50% |

테스트 케이스 수는 작성된 테스트 기준이며, 실제 운영 환경의 성능 지표를 의미하지 않습니다.

## Development Roadmap

### Phase 1. Security Automation Foundation

- [x] Authentication Log Analyzer
- [x] IP Threat Intelligence
- [x] Sensitive Data Scanner
- [x] Security Report Generator
- [x] Log Parser & Normalizer

### Phase 2. Security Infrastructure & Services

- [x] Docker-based Syslog Collector
- [ ] Security REST API
- [ ] Security Monitoring Dashboard

### Phase 3. Cloud Security

- [ ] AWS CloudTrail Analyzer
- [ ] AWS IAM Security Auditor

### Phase 4. Advanced Security Automation

- [ ] MITRE ATT&CK Mapping
- [ ] Mini SOAR Platform

## Security Principles

- Synthetic Data Only
- No Corporate or Confidential Data
- No Hardcoded API Keys
- Environment Variable Management
- Sensitive Data Masking
- Input Validation
- Exception Handling
- Principle of Least Privilege
- Container Security Hardening
- Automated Testing

## Author

**SooYoung Jung (Mond2749)**

Information Security Operations & Security Automation

GitHub: https://github.com/Mond2749

## License

MIT License