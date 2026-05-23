# Splunk Configuration

이 디렉터리는 Windows/Sysmon 로그 수집 및 필드 추출 문제를 해결하기 위해 수정한 Splunk 설정파일을 정리한 공간입니다.


## splunk-universal-forwarder/inputs.conf

Windows 엔드포인트의 splunk universal forwarder 설정 파일입니다.

경로:
`C:\Program Files\SplunkUniversalForwarder\etc\system\local\inputs.conf`

이 설정을 통해 Windows Security Event Log와 Sysmon Operational Log를 main 인덱스로 수집하도록 구성했습니다.


## splunk-enterprise/props.conf

Splunk Enterprise에 설치된 TA-microsoft-sysmon의 props.conf 설정파일입니다.

경로:
`/opt/splunk/etc/apps/TA-microsoft-sysmon/local/props.conf`

sysmon 로그는 정상적으로 수집되었지만 source 이름이 TA-microsoft-sysmon의 기본 설정과 달라 일부 필드가 제대로 추출되지 않았습니다.

이를 해결하기 위해 실제 수집된 source 값에 맞는 설정을 추가해서 sysmon 이벤트 필드가 정상적으로 추출되도록 설정했습니다.
