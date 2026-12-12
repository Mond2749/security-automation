import csv
import json
import unittest
import tempfile

from pathlib import Path

from parser import (
    FIELDS,
    parse_log,
    normalize_action,
    normalize_timestamp,
    normalize_ip,
    normalize_port,
    load_logs,
    save_csv,
    save_json,
)


class TestLogParser(unittest.TestCase):

    def setUp(self):
        """테스트용 가상 로그를 정의한다."""

        self.firewall_log = (
            "date=2026-12-12 time=10:00:00 "
            "srcip=192.0.2.10 dstip=198.51.100.20 "
            "dstport=443 action=accept"
        )

        self.vpn_log = (
            "2026-12-12 10:05:00 "
            "user=user01 src=192.0.2.20 "
            "action=Logon_Deny"
        )

        self.linux_log = (
            "Dec 12 10:10:00 server01 "
            "sshd[1234]: Failed password for user01 "
            "from 192.0.2.30 port 52341 ssh2"
        )

    # 방화벽 로그 파싱
    def test_firewall_parser(self):
        result = parse_log(self.firewall_log)

        self.assertEqual(result["log_type"], "FIREWALL")
        self.assertEqual(result["src_ip"], "192.0.2.10")
        self.assertEqual(result["dst_ip"], "198.51.100.20")
        self.assertEqual(result["dst_port"], 443)
        self.assertEqual(result["action"], "allow")

    # VPN 로그 파싱
    def test_vpn_parser(self):
        result = parse_log(self.vpn_log)

        self.assertEqual(result["log_type"], "VPN")
        self.assertEqual(result["username"], "user01")
        self.assertEqual(result["action"], "deny")

    # Linux 인증 로그 파싱
    def test_linux_parser(self):
        result = parse_log(self.linux_log)

        self.assertEqual(result["log_type"], "LINUX_AUTH")
        self.assertEqual(result["hostname"], "server01")
        self.assertEqual(result["username"], "user01")
        self.assertEqual(result["src_port"], 52341)
        self.assertEqual(result["auth_method"], "password")
        self.assertEqual(result["action"], "deny")

    # 존재하지 않는 사용자 인증 로그
    def test_invalid_user_parser(self):
        log = (
            "Dec 12 10:12:00 server02 "
            "sshd[1236]: Failed password for invalid user admin "
            "from 192.0.2.31 port 52343 ssh2"
        )

        result = parse_log(log)

        self.assertEqual(result["username"], "admin")
        self.assertEqual(result["action"], "deny")

    # 공개키 인증 성공
    def test_publickey_parser(self):
        log = (
            "Dec 12 10:13:00 server02 "
            "sshd[1237]: Accepted publickey for user02 "
            "from 192.0.2.32 port 52344 ssh2"
        )

        result = parse_log(log)

        self.assertEqual(result["auth_method"], "publickey")
        self.assertEqual(result["action"], "allow")

    # Action 정규화
    def test_normalize_action(self):
        cases = [
            ("FIREWALL", "accept", "allow"),
            ("FIREWALL", "drop", "deny"),
            ("VPN", "Logon_Deny", "deny"),
            ("VPN", "Network_Access", "allow"),
            ("VPN", "Redirect_Deny", "deny"),
            ("LINUX_AUTH", "Accepted", "allow"),
            ("LINUX_AUTH", "Failed", "deny"),
        ]

        for log_type, action, expected in cases:
            with self.subTest(action=action):
                self.assertEqual(
                    normalize_action(log_type, action),
                    expected,
                )

    # 알 수 없는 Action 처리
    def test_unknown_action(self):
        self.assertEqual(
            normalize_action("VPN", "Unknown_Action"),
            "unknown",
        )

    # 원본 Action 보존
    def test_original_action(self):
        result = parse_log(self.vpn_log)

        self.assertEqual(
            result["original_action"],
            "Logon_Deny",
        )

    # 일반 로그 시간 정규화
    def test_timestamp(self):
        result = normalize_timestamp(
            "2026-12-12",
            "10:00:00",
            "FIREWALL",
        )

        self.assertEqual(
            result,
            "2026-12-12T10:00:00+09:00",
        )

    # Linux 로그 시간 정규화
    def test_linux_timestamp(self):
        result = normalize_timestamp(
            "Dec 12",
            "10:00:00",
            "LINUX_AUTH",
        )

        self.assertEqual(
            result,
            "2026-12-12T10:00:00+09:00",
        )

    # 잘못된 날짜 처리
    def test_invalid_timestamp(self):
        with self.assertRaises(ValueError):
            normalize_timestamp(
                "2026-13-12",
                "10:00:00",
                "FIREWALL",
            )

    # IPv4 주소 검증
    def test_ipv4(self):
        self.assertEqual(
            normalize_ip("192.0.2.10"),
            "192.0.2.10",
        )

    # IPv6 주소 정규화
    def test_ipv6(self):
        self.assertEqual(
            normalize_ip("2001:0db8:0:0:0:0:0:1"),
            "2001:db8::1",
        )

    # 잘못된 IP 주소 검증
    def test_invalid_ip(self):
        with self.assertRaises(ValueError):
            normalize_ip("999.999.999.999")

    # IP 필드 미존재 처리
    def test_missing_ip(self):
        self.assertIsNone(normalize_ip(None))

    # 정상 포트 번호 검증
    def test_valid_port(self):
        self.assertEqual(normalize_port("443"), 443)
        self.assertEqual(normalize_port("65535"), 65535)

    # 잘못된 포트 번호 검증
    def test_invalid_port(self):
        for port in ["65536", "-1", "abc"]:
            with self.subTest(port=port):
                with self.assertRaises(ValueError):
                    normalize_port(port)

    # 지원하지 않는 로그 형식
    def test_unsupported_log(self):
        self.assertIsNone(
            parse_log("Invalid log format")
        )

    # 빈 로그 처리
    def test_empty_log(self):
        self.assertIsNone(parse_log(""))
        self.assertIsNone(parse_log("   "))

    # 잘못된 IP를 포함한 로그 처리
    def test_invalid_ip_log(self):
        log = self.firewall_log.replace(
            "192.0.2.10",
            "999.999.999.999",
        )

        self.assertIsNone(parse_log(log))

    # 공통 스키마 검증
    def test_common_schema(self):
        for log in [
            self.firewall_log,
            self.vpn_log,
            self.linux_log,
        ]:
            with self.subTest(log=log):
                result = parse_log(log)

                self.assertEqual(
                    list(result.keys()),
                    FIELDS,
                )

    # 원본 로그 보존
    def test_raw_log(self):
        result = parse_log(self.firewall_log)

        self.assertEqual(
            result["raw_log"],
            self.firewall_log,
        )

    # 여러 로그 파일 수집 및 실패 건수 검증
    def test_load_logs(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            input_dir = Path(temp_dir)

            (input_dir / "firewall.log").write_text(
                self.firewall_log + "\nInvalid log\n",
                encoding="utf-8",
            )

            (input_dir / "vpn.log").write_text(
                self.vpn_log + "\n",
                encoding="utf-8",
            )

            results, total, failed, errors = load_logs(
                input_dir
            )

            self.assertEqual(len(results), 2)
            self.assertEqual(total, 3)
            self.assertEqual(failed, 1)
            self.assertEqual(errors, 0)

    # 파일 인코딩 오류 검증
    def test_file_encoding_error(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            input_dir = Path(temp_dir)

            (input_dir / "invalid.log").write_bytes(
                b"\xff\xfe\xff"
            )

            results, total, failed, errors = load_logs(
                input_dir
            )

            self.assertEqual(errors, 1)
            self.assertEqual(results, [])

    # CSV 저장 검증
    def test_save_csv(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output_file = Path(temp_dir) / "output" / "logs.csv"

            results = [
                parse_log(self.firewall_log)
            ]

            save_csv(results, output_file)

            with output_file.open(
                encoding="utf-8-sig",
                newline="",
            ) as file:
                rows = list(csv.DictReader(file))

            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["action"], "allow")
            self.assertEqual(rows[0]["dst_port"], "443")

    # JSON 저장 검증
    def test_save_json(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output_file = Path(temp_dir) / "output" / "logs.json"

            results = [
                parse_log(self.firewall_log)
            ]

            save_json(results, output_file)

            with output_file.open(
                encoding="utf-8"
            ) as file:
                rows = json.load(file)

            self.assertEqual(rows, results)
            self.assertEqual(rows[0]["dst_port"], 443)
            self.assertIsNone(rows[0]["username"])


if __name__ == "__main__":
    unittest.main()