import unittest
import requests

from unittest.mock import patch, Mock

from analyzer import (
    check_ip,
    classify_risk,
    is_valid_public_ip,
    normalize_result,
)


class TestThreatIntelligence(unittest.TestCase):

    def test_critical_risk(self):
        """CRITICAL 위험도 분류 검증."""
        self.assertEqual(classify_risk(90), "CRITICAL")
        self.assertEqual(classify_risk(100), "CRITICAL")

    def test_high_risk(self):
        """HIGH 위험도 분류 검증."""
        self.assertEqual(classify_risk(70), "HIGH")
        self.assertEqual(classify_risk(89), "HIGH")

    def test_medium_risk(self):
        """MEDIUM 위험도 분류 검증."""
        self.assertEqual(classify_risk(30), "MEDIUM")
        self.assertEqual(classify_risk(69), "MEDIUM")

    def test_low_risk(self):
        """LOW 위험도 분류 검증."""
        self.assertEqual(classify_risk(1), "LOW")
        self.assertEqual(classify_risk(29), "LOW")

    def test_info_risk(self):
        """INFO 위험도 분류 검증."""
        self.assertEqual(classify_risk(0), "INFO")

    def test_public_ip(self):
        """공인 IP 검증."""
        self.assertTrue(is_valid_public_ip("8.8.8.8"))

    def test_private_ip(self):
        """사설 IP 제외 검증."""
        self.assertFalse(is_valid_public_ip("192.168.0.1"))
        self.assertFalse(is_valid_public_ip("10.0.0.1"))

    def test_invalid_ip(self):
        """잘못된 IP 주소 제외 검증."""
        self.assertFalse(is_valid_public_ip("999.999.999.999"))
        self.assertFalse(is_valid_public_ip("invalid-ip"))

    def test_reserved_ip(self):
        """예약 및 특수 목적 IP 제외 검증."""
        self.assertFalse(is_valid_public_ip("127.0.0.1"))
        self.assertFalse(is_valid_public_ip("192.0.2.1"))
        self.assertFalse(is_valid_public_ip("224.0.0.1"))

    def test_normalize_result(self):
        """API 응답 데이터 정규화 검증."""

        # 가상의 API 응답 데이터
        data = {
            "ipAddress": "192.0.2.10",
            "abuseConfidenceScore": 95,
            "countryCode": "US",
            "isp": "Example ISP",
            "totalReports": 100,
        }

        result = normalize_result(data)

        self.assertEqual(result["abuse_score"], 95)
        self.assertEqual(result["severity"], "CRITICAL")
        self.assertEqual(result["country"], "US")

    @patch("analyzer.API_KEY", "test-api-key")
    @patch("analyzer.requests.get")
    def test_api_success(self, mock_get):
        """정상 API 응답 검증."""

        # 가상의 HTTP 응답 생성
        mock_response = Mock()
        mock_response.status_code = 200

        mock_response.json.return_value = {
            "data": {
                "ipAddress": "8.8.8.8",
                "abuseConfidenceScore": 0,
            }
        }

        mock_get.return_value = mock_response

        result = check_ip("8.8.8.8")

        self.assertEqual(result["ipAddress"], "8.8.8.8")
        self.assertEqual(result["abuseConfidenceScore"], 0)

        # API 요청 함수가 한 번 호출되었는지 검증
        mock_get.assert_called_once()

    @patch("analyzer.API_KEY", "test-api-key")
    @patch("analyzer.requests.get")
    def test_api_timeout(self, mock_get):
        """API 타임아웃 발생 검증."""

        mock_get.side_effect = requests.exceptions.Timeout

        with self.assertRaises(requests.exceptions.Timeout):
            check_ip("8.8.8.8")

    @patch("analyzer.API_KEY", "test-api-key")
    @patch("analyzer.requests.get")
    def test_api_authentication_error(self, mock_get):
        """API 인증 오류 검증."""

        mock_response = Mock()
        mock_response.status_code = 401

        mock_response.raise_for_status.side_effect = (
            requests.exceptions.HTTPError(
                response=mock_response
            )
        )

        mock_get.return_value = mock_response

        with self.assertRaises(requests.exceptions.HTTPError):
            check_ip("8.8.8.8")

    @patch("analyzer.API_KEY", "test-api-key")
    @patch("analyzer.requests.get")
    def test_api_rate_limit(self, mock_get):
        """API 호출 한도 초과 검증."""

        mock_response = Mock()
        mock_response.status_code = 429

        mock_response.raise_for_status.side_effect = (
            requests.exceptions.HTTPError(
                response=mock_response
            )
        )

        mock_get.return_value = mock_response

        with self.assertRaises(requests.exceptions.HTTPError):
            check_ip("8.8.8.8")

    @patch("analyzer.API_KEY", None)
    @patch("analyzer.requests.get")
    def test_missing_api_key(self, mock_get):
        """API Key 미설정 검증."""

        with self.assertRaises(ValueError):
            check_ip("8.8.8.8")

        # API Key가 없으면 외부 요청을 하지 않아야 한다.
        mock_get.assert_not_called()


if __name__ == "__main__":
    unittest.main()
