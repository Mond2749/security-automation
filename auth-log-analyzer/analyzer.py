import csv
from pathlib import Path
from collections import defaultdict, deque
from datetime import datetime, timedelta

# 프로젝트 경로 및 입출력 파일 설정
BASE_DIR = Path(__file__).parent
LOG_FILE = BASE_DIR / "data" / "sample_auth.csv"
OUTPUT_FILE = BASE_DIR / "output" / "alerts.csv"

# 이상 행위 탐지 정책
FAIL_THRESHOLD = 5
TIME_WINDOW = 5

# 탐지 결과 표준 필드
ALERT_FIELDS = [
    "timestamp",
    "detection_name",
    "severity",
    "src_ip",
    "username",
    "failed_count",
    "window_minutes",
]


def load_logs(file_path):
    """CSV 인증 로그를 읽어 리스트로 반환한다."""
    with open(file_path, "r", encoding="utf-8") as file:
        return list(csv.DictReader(file))


def create_alert(
    timestamp,
    detection_name,
    severity,
    failed_count,
    src_ip="",
    username="",
):
    """표준화된 탐지 이벤트를 생성한다."""
    return {
        "timestamp": timestamp,
        "detection_name": detection_name,
        "severity": severity,
        "src_ip": src_ip,
        "username": username,
        "failed_count": failed_count,
        "window_minutes": TIME_WINDOW,
    }


def detect_repeated_failures(logs, field, detection_name):
    """일정 시간 내 동일 대상의 반복 로그인 실패를 탐지한다."""
    failed_events = defaultdict(deque)
    alerted = set()
    alerts = []

    sorted_logs = sorted(logs, key=lambda log: log["timestamp"])

    for log in sorted_logs:

        # 로그인 실패 이벤트만 분석
        if log["action"] != "failed":
            continue

        target = log[field]
        event_time = datetime.strptime(
            log["timestamp"], "%Y-%m-%d %H:%M:%S"
        )

        events = failed_events[target]

        # 탐지 시간 범위를 벗어난 이벤트 제거
        while events and (
            event_time - events[0] > timedelta(minutes=TIME_WINDOW)
        ):
            events.popleft()

        # 임계치 미만으로 감소하면 재탐지 허용
        if len(events) < FAIL_THRESHOLD:
            alerted.discard(target)

        events.append(event_time)

        # 임계치 충족 및 중복 탐지 여부 확인
        if len(events) >= FAIL_THRESHOLD and target not in alerted:
            alert = create_alert(
                timestamp=log["timestamp"],
                detection_name=detection_name,
                severity="HIGH",
                failed_count=len(events),
                src_ip=target if field == "src_ip" else "",
                username=target if field == "username" else "",
            )

            alerts.append(alert)
            alerted.add(target)

    return alerts


def detect_success_after_failures(logs):
    """반복 로그인 실패 이후 성공한 인증 이벤트를 탐지한다."""
    failed_events = defaultdict(deque)
    alerts = []

    sorted_logs = sorted(logs, key=lambda log: log["timestamp"])

    for log in sorted_logs:

        # IP와 계정을 복합 키로 사용
        target = (log["src_ip"], log["username"])

        event_time = datetime.strptime(
            log["timestamp"], "%Y-%m-%d %H:%M:%S"
        )

        events = failed_events[target]

        # 탐지 시간 범위를 벗어난 이벤트 제거
        while events and (
            event_time - events[0] > timedelta(minutes=TIME_WINDOW)
        ):
            events.popleft()

        if log["action"] == "failed":
            events.append(event_time)

        elif log["action"] == "success":

            # 로그인 성공 이전 실패 횟수 확인
            if len(events) >= FAIL_THRESHOLD:
                alert = create_alert(
                    timestamp=log["timestamp"],
                    detection_name="Success After Failures",
                    severity="CRITICAL",
                    failed_count=len(events),
                    src_ip=log["src_ip"],
                    username=log["username"],
                )

                alerts.append(alert)

            # 로그인 성공 이후 실패 이력 초기화
            events.clear()

    return alerts


def save_alerts(alerts, file_path):
    """탐지 결과를 CSV 파일로 저장한다."""

    # 출력 디렉터리가 없으면 자동 생성
    file_path.parent.mkdir(parents=True, exist_ok=True)

    with open(file_path, "w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=ALERT_FIELDS)

        writer.writeheader()
        writer.writerows(alerts)


def main():
    """인증 로그 분석 및 탐지 결과 저장을 실행한다."""
    logs = load_logs(LOG_FILE)
    alerts = []

    # 탐지 정책별 결과 통합
    alerts.extend(
        detect_repeated_failures(logs, "src_ip", "Brute Force")
    )

    alerts.extend(
        detect_repeated_failures(logs, "username", "Account Attack")
    )

    alerts.extend(
        detect_success_after_failures(logs)
    )

    # 탐지 결과 시간순 정렬
    alerts.sort(key=lambda alert: alert["timestamp"])

    # 탐지 결과 출력
    print(f"Total logs: {len(logs)}")
    print(f"Total alerts: {len(alerts)}")

    for alert in alerts:
        print(
            f"[{alert['severity']}] "
            f"{alert['detection_name']} | "
            f"IP: {alert['src_ip'] or '-'} | "
            f"User: {alert['username'] or '-'} | "
            f"Failed: {alert['failed_count']}"
        )

    # 탐지 결과 CSV 저장
    save_alerts(alerts, OUTPUT_FILE)

    print(f"Results saved: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()