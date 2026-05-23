# Suspicious File Creation Detection

## 개요

Windows 엔드포인트에서 PowerShell, cmd, certutil, bitsadmin과 같은 프로세스가 사용자 경로에 파일을 생성하는 이벤트를 탐지한다.

## 사용 로그

- Microsoft-Windows-Sysmon/Operational
- EventCode 11

## MITRE ATT&CK

- Tactic: Command and Control
- Technique: Ingress Tool Transfer - T1105

## 시나리오

Windows 엔드포인트에서 PowerShell을 사용하여 malware.exe 파일이 다운로드되었다.

## SPL 쿼리

```spl
index=main source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=11
    (
    Image="*\\powershell.exe"
    OR Image="*\\cmd.exe"
    OR Image="*\\certutil.exe"
    OR Image="*\\bitsadmin.exe"
    )
    (
    TargetFilename="*\\Downloads\\*"
    OR TargetFilename="*\\Temp\\*"
    OR TargetFilename="*\\Public\\*"
    OR TargetFilename="C:\\Users\\*"
    )
    NOT TargetFilename="*PSScriptPolicyTest*"
    NOT TargetFilename="*StartupProfileData*"
| table _time, User, Image, TargetFilename
| sort -_time
```

main 인덱스의 Microsoft-Windows-Sysmon/Operational에서 파일 생성 이벤트를 검색한다.
그중 powershell, cmd, certutil, bitsadmin처럼 파일 다운로드나 실행에 악용될 수 있는 프로세스에서 발생한 파일 생성 이벤트만 필터링한다.
이후 Downloads, Temp, Public, Users 경로처럼 사용자가 파일을 생성하거나 다운로드하기 쉬운 경로를 대상으로 확인한다.
마지막으로 PowerShell 실행 과정에서 정상적으로 생성될 수 있는 `PSScriptPolicyTest`, `StartupProfileData` 관련 파일은 제외하고 시간, 사용자, 실행 프로세스, 생성된 파일 경로를 표 형태로 출력한다.

## 탐지 결과

![Suspicious File Creation Detection](../screenshots/detections/05_suspicious_file_creation.png)

`employee` 사용자의 Powershell 프로세스에서 `C:\Users\employee\malware.exe` 파일이 생성된 이벤트가 탐지되었다.
