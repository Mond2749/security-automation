import unittest
import tempfile
import csv

from pathlib import Path

from scanner import (
    validate_rrn,
    validate_card,
    mask_value,
    scan_text,
    scan_files,
    save_findings,
)


class TestSensitiveDataScanner(unittest.TestCase):

    # 주민등록번호 날짜 검증
    def test_valid_rrn(self):
        self.assertTrue(
            validate_rrn("900101-1000000")
        )

    def test_invalid_rrn(self):
        self.assertFalse(
            validate_rrn("991332-1000000")
        )

    def test_leap_year_rrn(self):
        self.assertTrue(
            validate_rrn("000229-3000000")
        )

    def test_invalid_leap_year_rrn(self):
        self.assertFalse(
            validate_rrn("010229-3000000")
        )

    # 신용카드 체크섬 검증
    def test_valid_card(self):
        self.assertTrue(
            validate_card("4111-1111-1111-1111")
        )

    def test_invalid_card(self):
        self.assertFalse(
            validate_card("1234-5678-9012-3456")
        )

    # 개인정보 유형별 탐지
    def test_detect_rrn(self):
        findings = scan_text("RRN: 900101-1000000")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["data_type"], "RRN")

    def test_detect_phone(self):
        findings = scan_text("Phone: 010-0000-0000")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["data_type"], "PHONE")

    def test_detect_email(self):
        findings = scan_text("Email: user@example.com")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["data_type"], "EMAIL")

    def test_detect_card(self):
        findings = scan_text("Card: 4111-1111-1111-1111")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["data_type"], "CARD")

    # 개인정보 마스킹 검증
    def test_masking(self):
        cases = [
            ("RRN", "900101-1000000", "******-*******"),
            ("PHONE", "010-0000-0000", "010-****-****"),
            ("EMAIL", "user@example.com", "***@***"),
            ("CARD", "4111-1111-1111-1111", "****-****-****-****"),
        ]

        for data_type, value, expected in cases:
            with self.subTest(data_type=data_type):
                self.assertEqual(
                    mask_value(data_type, value),
                    expected,
                )

    # 오탐 검증
    def test_false_positive(self):
        text = """
        RRN: 991332-1000000
        Phone: 010-123-123
        Email: user@example
        Card: 1234-5678-9012-3456
        IP: 192.0.2.10
        """

        self.assertEqual(scan_text(text), [])

    def test_empty_text(self):
        self.assertEqual(scan_text(""), [])

    # 한 줄에서 다수 개인정보 탐지
    def test_multiple_findings(self):
        text = "010-0000-0000 user@example.com"
        self.assertEqual(len(scan_text(text)), 2)

    # 탐지 위치 검증
    def test_line_number(self):
        text = "Normal data\nuser@example.com"
        findings = scan_text(text)
        self.assertEqual(findings[0]["line_number"], 2)

    # 다수 파일 및 하위 디렉터리 스캔 검증
    def test_scan_files(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            input_dir = Path(temp_dir)

            (input_dir / "sample.txt").write_text(
                "user@example.com",
                encoding="utf-8",
            )

            sub_dir = input_dir / "sub"
            sub_dir.mkdir()

            (sub_dir / "sample.txt").write_text(
                "010-0000-0000",
                encoding="utf-8",
            )

            findings, scanned, errors = scan_files(input_dir)

            self.assertEqual(scanned, 2)
            self.assertEqual(errors, 0)
            self.assertEqual(len(findings), 2)

    # 파일 읽기 오류 처리 검증
    def test_file_read_error(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            input_dir = Path(temp_dir)

            (input_dir / "invalid.txt").write_bytes(
                b"\xff\xfe\xff"
            )

            findings, scanned, errors = scan_files(input_dir)

            self.assertEqual(scanned, 0)
            self.assertEqual(errors, 1)
            self.assertEqual(findings, [])

    # CSV 저장 및 원본 개인정보 미포함 검증
    def test_save_findings(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output_file = Path(temp_dir) / "findings.csv"

            findings = scan_text("user@example.com")
            findings[0]["file_name"] = "sample.txt"

            save_findings(findings, output_file)

            with output_file.open(
                encoding="utf-8-sig",
                newline="",
            ) as file:
                rows = list(csv.DictReader(file))

            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["masked_value"], "***@***")

            self.assertNotIn(
                "user@example.com",
                output_file.read_text(encoding="utf-8-sig"),
            )


if __name__ == "__main__":
    unittest.main()