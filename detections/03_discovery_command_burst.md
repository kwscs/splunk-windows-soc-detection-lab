# Discovery Command Burst Detection

## 개요

공격자가 시스템 침투 후 정보를 수집하기 위해 실행하는 Discovery 명령어가 짧은 시간 안에 많이 실행되는 것을 탐지한다.

## 사용 로그

- Microsoft-Windows-Sysmon/Operational
- EventCode 1

## MITRE ATT&CK

- Tactic : Discovery
- Technique : System owner/user Discovery - T1033
- Technique : System Network Configuration Discovery - T1016
- Technique : Account Discovery - T1087
- Technique : System Information Discovery - T1082

## 시나리오

Windows 엔드포인트에서 PowerShell을 통해 `ipconfig /all`, `net user`, `net localgroup administrators`, `whoami /all` 명령어가 짧은 시간 안에 연속 실행되었다.

## SPL 쿼리

```spl
index=main source="xmlwineventlog:microsoft-windows-sysmon/operational" EventCode=1
    (
    Image="*\\whoami.exe"
    OR Image="*\\ipconfig.exe"
    OR Image="*\\net.exe"
    OR Image="*\\net1.exe"
    OR Image="*\\nltest.exe"
    OR Image="*\\systeminfo.exe"
    )
| bin _time span=5m
| stats count AS cmd_count,
    values(CommandLine) AS commands
    BY _time, ParentImage
| where cmd_count >= 3
| sort _time
```

main 인덱스의 Microsoft-Windows-Sysmon/Operational에서 프로세스 생성 이벤트(EventCode 1)를 검색한다.
그중 `whoami`, `ipconfig`, `net`, `net1`, `nltest`, `systeminfo`처럼 시스템, 계정, 네트워크 정보를 확인하는 명령어만 필터링한다.
이벤트를 5분 단위로 묶고 부모 프로세스별로 실행된 Discovery 명령어 개수와 명령어 목록을 집계한다.
마지막으로 5분 안에 3개 이상의 Discovery 명령어가 실행된 경우만 표시하여 명령어 연속 실행 패턴을 확인한다.

## 탐지 결과

![Discovery Command Burst Detection](../screenshots/detections/03_discovery_command_burst.png)

PowerShell에서 `ipconfig /all`, `net localgroup administrators`, `net user`, `whoami /all` 명령어가 짧은 시간 여러 번 실행된 이벤트가 탐지되었다.
