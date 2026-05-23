# Brute force detection

## 개요

동일한 IP에서 5분 이내에 다수의 로그인 실패가 발생하는 패턴을 탐지한다.
SMB Brute force 공격 시 짧은 시간 안에 대량의 인증 실패가 발생하는 특성을 이용했다.

## 사용 로그

- Windows Security Event Log
- EventCode 4625
- Logon type 3

## MITRE ATT&CK

- Tactic : Credential Access
- Technique : Brute Force - T1110

## 시나리오

Kali Linux에서 NetExec를 사용하여 Windows 엔드포인트에 SMB Brute Force 공격을 수행했다.
워드리스트는 SecLists의 2024-197_most_used_passwords.txt 에 임의로 실제 비밀번호(employee123)를 추가한 것을 사용했다.


## SPL 쿼리


```spl
index=main source="wineventlog:security" EventCode=4625 Logon_Type=3
| eval target_account=mvfilter(Account_Name!="-" AND Account_Name!="")
| bin _time span=5m
| stats count AS fail_count, dc(target_account) AS unique_accounts, values(target_account) AS targeted_accounts BY _time, Source_Network_Address
| where fail_count >= 5
```


main 인덱스의 windows security event log를 검색하고 네트워크를 통한 로그인 중 실패한 이벤트만 가져온 후 windows 이벤트에서 함께 잡히는 불필요한 값들("-", "")을 제거한다.
그 후 5분 단위로 이벤트를 묶어 짧은 시간 내 반복된 로그인 실패를 확인할 수 있도록 한다.
5분 구간과 IP 별로 로그인 실패 횟수와 대상 계정 수와 목록을 집계한다.


## 결과

![Brute Force Detection](../screenshots/detections/01_brute_force_detection.png)


`192.168.122.96` 에서 `employee` 계정 대상으로 5분 내 11건의 로그인 실패가 탐지되었다.
