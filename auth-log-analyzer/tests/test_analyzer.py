import unittest
from datetime import datetime, timedelta

from analyzer import (
    detect_repeated_failures,
    detect_success_after_failures,
)


def create_logs(
    count,
    interval=10,
    action="failed",
    src_ip="192.0.2.20",
    username="user02",
):
    """테스트용 가상 인증 로그를 생성한다."""
    start_time = datetime(2026, 12, 12, 9, 0, 0)
    logs = []

    for i in range(count):
        event_time = start_time + timedelta(seconds=i * interval)

        logs.append({
            "timestamp": event_time.strftime("%Y-%m-%d %H:%M:%S"),
            "src_ip": src_ip,
            "username": username,
            "action": action,
        })

    return logs


class TestAuthAnalyzer(unittest.TestCase):
    """인증 로그 이상 행위 탐지 정책을 검증한다."""

    def test_normal_login(self):
        """정상 로그인은 탐지하지 않아야 한다."""
        logs = create_logs(1, action="success")

        alerts = detect_repeated_failures(
            logs, "src_ip", "Brute Force"
        )

        self.assertEqual(len(alerts), 0)

    def test_below_threshold(self):
        """실패 횟수가 임계치 미만이면 탐지하지 않는다."""
        logs = create_logs(4)

        alerts = detect_repeated_failures(
            logs, "src_ip", "Brute Force"
        )

        self.assertEqual(len(alerts), 0)

    def test_brute_force(self):
        """동일 IP의 반복 로그인 실패를 탐지한다."""
        logs = create_logs(5)

        alerts = detect_repeated_failures(
            logs, "src_ip", "Brute Force"
        )

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["failed_count"], 5)
        self.assertEqual(alerts[0]["src_ip"], "192.0.2.20")

    def test_account_attack(self):
        """동일 계정의 반복 로그인 실패를 탐지한다."""
        logs = create_logs(5)

        alerts = detect_repeated_failures(
            logs, "username", "Account Attack"
        )

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["username"], "user02")

    def test_outside_time_window(self):
        """탐지 시간 범위를 초과하면 탐지하지 않는다."""
        logs = create_logs(5, interval=3600)

        alerts = detect_repeated_failures(
            logs, "src_ip", "Brute Force"
        )

        self.assertEqual(len(alerts), 0)

    def test_success_after_failures(self):
        """반복 로그인 실패 이후 성공을 탐지한다."""
        logs = create_logs(5)

        logs.append({
            "timestamp": "2026-12-12 09:01:00",
            "src_ip": "192.0.2.20",
            "username": "user02",
            "action": "success",
        })

        alerts = detect_success_after_failures(logs)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "CRITICAL")
        self.assertEqual(alerts[0]["failed_count"], 5)

    def test_duplicate_alert_prevention(self):
        """연속된 반복 실패의 중복 탐지를 방지한다."""
        logs = create_logs(10)

        alerts = detect_repeated_failures(
            logs, "src_ip", "Brute Force"
        )

        self.assertEqual(len(alerts), 1)

    def test_empty_logs(self):
        """빈 로그에서도 정상적으로 동작해야 한다."""
        alerts = detect_repeated_failures(
            [], "src_ip", "Brute Force"
        )

        self.assertEqual(len(alerts), 0)
        self.assertEqual(detect_success_after_failures([]), [])


if __name__ == "__main__":
    unittest.main()