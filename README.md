# Splunk Windows SOC Detection Lab

Splunk, Windows Event Log, Sysmon을 활용한 Windows SOC 탐지 Lab입니다.

## Project Overview

이 프로젝트는 windows 환경에서 발생하는 인증 실패, 계정 잠금, Discovery 명령 실행, 의심스러운 외부 연결, 의심스러운 파일 생성 이벤트를 Splunk로 수집하고 탐지하는 보안관제 실습 프로젝트입니다.

## Lab Environment

- Host OS : Arch Linux
- Virtualization : KVM/QEMU
- SIEM : Splunk Enterprise
- Endpoint : Windows 10 pro
- Log Sources : Windows Security Event Log, Sysmon
- Attacker VM : Kali Linux

## Lab Architecturer

![Lab Architecture](architecture/Lab-Diagram.png)

## Detection Scenarios

1. Brute Force 로그인 실패 탐지
2. 로그인 실패 및 계정 잠금 탐지
3. Discovery 명령어 연속 실행 탐지
4. 의심스러운 외부 네트워크 연결 탐지
5. 의심스러운 파일 생성 탐지

## Dashboard Screenshots

### Authentication Monitoring

![Authentication Monitoring](screenshots/authentication-monitoring.png)

### Endpoint Activity Monitoring

![Endpoint Activity Monitoring](screenshots/endpoint-activity-monitoring.png)

## Repository Structure

```text
splunk-windows-soc-detection-lab/
├── README.md
├── architecture/
│   └── Lab-Diagram.png
├── screenshots/
│   ├── authentication-monitoring.png
│   ├── endpoint-activity-monitoring.png
│   └── detections/
│       ├── 01_brute_force_detection.png
│       ├── 02_failed_login_lockout.png
│       ├── 03_discovery_command_burst.png
│       ├── 04_suspicious_connection.png
│       └── 05_suspicious_file_creation.png
├── configs/
│   ├── README.md
│   ├── splunk-universal-forwarder/
│   │   └── inputs.conf
│   └── splunk-enterprise/
│       └── props.conf
└── detections/
    ├── 01_brute_force_detection.md
    ├── 02_failed_login_lockout.md
    ├── 03_discovery_command_burst.md
    ├── 04_suspicious_connection.md
    └── 05_suspicious_file_creation.md
```
