import unittest
import tempfile

from pathlib import Path

from reporter import (
    BASE_DIR,
    load_csv,
    normalize_severity,
    count_severity,
    build_summary,
    render_count_table,
    render_status_table,
    generate_report,
)


class TestSecurityReportGenerator(unittest.TestCase):

    def setUp(self):
        """테스트용 가상 보안 분석 데이터를 생성한다."""

        self.collected = {
            "SIEM": {
                "status": "OK",
                "rows": [
                    {
                        "detection_name": "Repeated Login Failure",
                        "severity": "HIGH",
                    },
                    {
                        "detection_name": "Repeated Login Failure",
                        "severity": "HIGH",
                    },
                    {
                        "detection_name": "Success After Failure",
                        "severity": "MEDIUM",
                    },
                ],
            },
            "THREAT_INTEL": {
                "status": "OK",
                "rows": [
                    {"severity": "HIGH"},
                    {"severity": "INFO"},
                    {"severity": "INFO"},
                    {"severity": "LOW"},
                ],
            },
            "DLP": {
                "status": "OK",
                "rows": [
                    {"data_type": "RRN"},
                    {"data_type": "EMAIL"},
                    {"data_type": "EMAIL"},
                ],
            },
        }

    # 정상 CSV 파일 읽기
    def test_load_csv(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            file_path = Path(temp_dir) / "sample.csv"

            file_path.write_text(
                "severity\nHIGH\nLOW\n",
                encoding="utf-8",
            )

            result = load_csv(file_path, {"severity"})

            self.assertEqual(result["status"], "OK")
            self.assertEqual(len(result["rows"]), 2)

    # 파일 누락 검증
    def test_missing_file(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            file_path = Path(temp_dir) / "missing.csv"

            result = load_csv(file_path, {"severity"})

            self.assertEqual(result["status"], "MISSING")
            self.assertEqual(result["rows"], [])

    # 필수 필드 누락 검증
    def test_invalid_schema(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            file_path = Path(temp_dir) / "sample.csv"

            file_path.write_text(
                "username\nuser01\n",
                encoding="utf-8",
            )

            result = load_csv(file_path, {"severity"})

            self.assertEqual(
                result["status"],
                "INVALID_SCHEMA",
            )

    # 정상 파일의 탐지 결과가 0건인 경우
    def test_empty_csv(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            file_path = Path(temp_dir) / "empty.csv"

            file_path.write_text(
                "severity\n",
                encoding="utf-8",
            )

            result = load_csv(file_path, {"severity"})

            self.assertEqual(result["status"], "OK")
            self.assertEqual(result["rows"], [])

    # 인코딩 오류 검증
    def test_invalid_encoding(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            file_path = Path(temp_dir) / "invalid.csv"

            file_path.write_bytes(b"\xff\xfe\xff")

            result = load_csv(file_path, {"severity"})

            self.assertEqual(result["status"], "ERROR")

    # 위험도 표준화 검증
    def test_normalize_severity(self):
        self.assertEqual(
            normalize_severity(" high "),
            "HIGH",
        )

        self.assertEqual(
            normalize_severity("medium"),
            "MEDIUM",
        )

    def test_unknown_severity(self):
        for value in [None, "", "INVALID"]:
            with self.subTest(value=value):
                self.assertEqual(
                    normalize_severity(value),
                    "UNKNOWN",
                )

    # 위험도별 통계 집계
    def test_count_severity(self):
        rows = [
            {"severity": "HIGH"},
            {"severity": "HIGH"},
            {"severity": "LOW"},
            {"severity": "INVALID"},
        ]

        result = count_severity(rows)

        self.assertEqual(result["HIGH"], 2)
        self.assertEqual(result["LOW"], 1)
        self.assertEqual(result["UNKNOWN"], 1)
        self.assertEqual(result["CRITICAL"], 0)

    # 프로젝트별 통합 집계
    def test_build_summary(self):
        summary = build_summary(self.collected)

        self.assertEqual(summary["siem_total"], 3)
        self.assertEqual(summary["threat_total"], 4)
        self.assertEqual(summary["dlp_total"], 3)
        self.assertTrue(summary["is_complete"])

    # 탐지 정책별 집계
    def test_detection_counts(self):
        summary = build_summary(self.collected)

        self.assertEqual(
            summary["detection_counts"]["Repeated Login Failure"],
            2,
        )

        self.assertEqual(
            summary["dlp_counts"]["EMAIL"],
            2,
        )

    # 데이터 수집 실패 검증
    def test_incomplete_summary(self):
        self.collected["DLP"] = {
            "status": "MISSING",
            "rows": [],
        }

        summary = build_summary(self.collected)

        self.assertFalse(summary["is_complete"])
        self.assertEqual(
            summary["source_status"]["DLP"],
            "MISSING",
        )

    # HTML 테이블 생성 검증
    def test_render_count_table(self):
        html = render_count_table({"HIGH": 3})

        self.assertIn("HIGH", html)
        self.assertIn("100.0%", html)

    # 빈 통계 처리 검증
    def test_empty_count_table(self):
        html = render_count_table({})

        self.assertIn("No records available", html)

    # HTML 삽입 공격 방어 검증
    def test_html_escape(self):
        html = render_count_table({
            "<script>alert(1)</script>": 1,
        })

        self.assertNotIn("<script>", html)
        self.assertIn("&lt;script&gt;", html)

    # 데이터 수집 상태 표시 검증
    def test_render_status_table(self):
        html = render_status_table({
            "SIEM": "OK",
            "DLP": "MISSING",
        })

        self.assertIn("status-ok", html)
        self.assertIn("status-error", html)
        self.assertIn("MISSING", html)

    # HTML 보고서 생성 검증
    def test_generate_report(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output_file = Path(temp_dir) / "report.html"

            summary = build_summary(self.collected)

            generate_report(
                summary,
                BASE_DIR / "templates" / "report.html",
                output_file,
            )

            self.assertTrue(output_file.exists())

            html = output_file.read_text(
                encoding="utf-8"
            )

            self.assertIn(
                "Security Monitoring Report",
                html,
            )

            self.assertNotIn("$siem_total", html)

    # 데이터 누락 시 경고 표시 검증
    def test_incomplete_report(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output_file = Path(temp_dir) / "report.html"

            self.collected["DLP"] = {
                "status": "MISSING",
                "rows": [],
            }

            summary = build_summary(self.collected)

            generate_report(
                summary,
                BASE_DIR / "templates" / "report.html",
                output_file,
            )

            html = output_file.read_text(
                encoding="utf-8"
            )

            self.assertIn("N/A", html)
            self.assertIn(
                "Report data is incomplete",
                html,
            )
            self.assertIn(
                "Data source unavailable",
                html,
            )


if __name__ == "__main__":
    unittest.main()