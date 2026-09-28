# Suspicious Connection Detection

## 개요

Windows 엔드포인트에서 PowerShell, cmd, rundll32, mshta와 같은 프로세스가 localhost가 아닌 ip로 네트워크 연결을 시도하는 이벤트를 탐지한다.

## 사용 로그

- Microsoft-Windows-Sysmon/Operational
- EventCode 3

## MITRE ATT&CK

- Tactic: Command and Control
- Technique: Application Layer Protocol - T1071

## 시나리오

Windows 엔드포인트에서 PowerShell을 통해 Kali Linux의 HTTP 서버 `192.168.122.96:8080`으로 네트워크 연결이 발생했다.

## SPL 쿼리

```spl
index=main source="xmlwineventlog:microsoft-windows-sysmon/operational" EventCode=3
    (
    Image="*\\powershell.exe"
    OR Image="*\\cmd.exe"
    OR Image="*\\rundll32.exe"
    OR Image="*\\mshta.exe"
    )
    NOT DestinationIp IN ("127.0.0.1", "0:0:0:0:0:0:0:1")
| table _time, User, Image, DestinationIp, DestinationPort
| sort -_time
```

main 인덱스의 Microsoft-Windows-Sysmon/Operational에서 네트워크 연결 이벤트(EventCode 3)를 검색한다.
그 중 powershell, cmd, rundll32, mshta처럼 공격에 악용될 수 있는 프로세스에서 발생한 네트워크 연결만 필터링한다.
로컬호스트 주소는 제외하고 시간, 사용자, 실행 프로세스, 목적지 IP, 목적지 포트를 표 형태로 출력한다.

## 탐지 결과

![Suspicious Network Connection Detection](../screenshots/detections/04_suspicious_connection.png)

`employee` 사용자의 PowerShell 프로세스에서 `192.168.122.96:8080`으로 네트워크 연결 이벤트가 탐지되었다.

