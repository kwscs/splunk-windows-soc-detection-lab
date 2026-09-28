# Failed Login to Lockout Detection

## 개요

Brute Force 공격으로 인한 로그인 실패가 반복된 뒤 계정이 잠기는 이벤트를 탐지한다.

## 사용 로그

- Windows Security Event Log
- EventCode 4625
- EventCode 4740

## MITRE ATT&CK

- Tactic : Credential Access
- Technique : Brute Force - T1110

## 시나리오

Kali Linux에서 Windows 엔드포인트의 employee 계정을 대상으로 SecLists 워드리스트를 이용해 SMB Brute Force 공격이 수행되었다.

## SPL 쿼리

```spl
index=main source="wineventlog:security" (EventCode=4625 OR EventCode=4740) Account_Name=employee
| sort _time
| table _time, EventCode, Account_Name, Source_Network_Address
```

main 인덱스의 Windows Security Event Log를 검색하고 로그인 실패 이벤트와 계정 잠금 이벤트를 가져온다.
그중 employee 계정과 관련된 이벤트만 필터링한 뒤 발생 시간 순서대로 정렬한 후 시간, 이벤트 코드, 계정명, 소스 IP를 표 형태로 출력하여 반복적인 로그인 실패 이후 계정 잠금이 발생했는지 확인한다.

## 탐지 결과

![Failed Login to Lockout](../screenshots/detections/02_failed_login_lockout.png)


`employee` 계정에 대해 반복적인 로그인 실패 이벤트가 발생한 뒤, EventCode 4740 계정 잠금 이벤트가 발생한 것이 탐지되었다.
