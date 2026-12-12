import os
import requests
import csv
import ipaddress

from collections import Counter
from pathlib import Path
from dotenv import load_dotenv

# 프로젝트 경로 설정
BASE_DIR = Path(__file__).resolve().parent

# 환경변수 및 API Key 불러오기
load_dotenv(BASE_DIR / ".env")

API_KEY = os.getenv("ABUSEIPDB_API_KEY")
API_URL = "https://api.abuseipdb.com/api/v2/check"

# API 요청 설정
TIMEOUT = 10
MAX_AGE_DAYS = 90


def check_ip(ip_address):
    """AbuseIPDB API를 통해 IP 위협 정보를 조회한다."""

    # API Key 존재 여부 확인
    if not API_KEY:
        raise ValueError("API Key is not configured.")

    # HTTP 요청 헤더 설정
    headers = {
        "Key": API_KEY,
        "Accept": "application/json",
    }

    # API 요청 파라미터 설정
    params = {
        "ipAddress": ip_address,
        "maxAgeInDays": MAX_AGE_DAYS,
    }

    # REST API GET 요청
    response = requests.get(
        API_URL,
        headers=headers,
        params=params,
        timeout=TIMEOUT,
    )

    # HTTP 응답 오류 확인
    response.raise_for_status()

    # JSON 응답 데이터를 딕셔너리로 반환
    return response.json()["data"]

def load_ips(file_path):
    """CSV 파일에서 분석 대상 IP 목록을 불러온다."""

    with open(file_path, "r", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)

        return [
            row["ip_address"].strip()
            for row in reader
            if row["ip_address"].strip()
        ]

def is_valid_public_ip(ip_address):
    """유효한 글로벌 유니캐스트 IP 주소인지 검증한다."""

    try:
        ip = ipaddress.ip_address(ip_address)

        # 사설 IP, 예약 IP, 멀티캐스트 등 조회 제외
        return (
            ip.is_global
            and not ip.is_multicast
            and not ip.is_reserved
        )

    except ValueError:
        # 잘못된 IP 주소 형식
        return False

def classify_risk(score):
    """위협 신뢰도 점수를 기준으로 위험도를 분류한다."""

    if score >= 90:
        return "CRITICAL"

    elif score >= 70:
        return "HIGH"

    elif score >= 30:
        return "MEDIUM"

    elif score >= 1:
        return "LOW"

    else:
        return "INFO"

def normalize_result(data):
    """API 응답 데이터를 표준화된 위협 정보로 변환한다."""

    score = data["abuseConfidenceScore"]

    return {
        "ip_address": data["ipAddress"],
        "abuse_score": score,
        "severity": classify_risk(score),
        "country": data.get("countryCode"),
        "isp": data.get("isp"),
        "domain": data.get("domain"),
        "usage_type": data.get("usageType"),
        "is_tor": data.get("isTor"),
        "total_reports": data.get("totalReports"),
        "last_reported_at": data.get("lastReportedAt"),
    }

def save_results(results, file_path):
    """IP 위협 분석 결과를 CSV 파일로 저장한다."""

    # 출력 디렉터리가 없으면 자동 생성
    file_path.parent.mkdir(parents=True, exist_ok=True)

    # CSV 출력 필드 정의
    fieldnames = [
        "ip_address",
        "abuse_score",
        "severity",
        "country",
        "isp",
        "domain",
        "usage_type",
        "is_tor",
        "total_reports",
        "last_reported_at",
    ]

    # 위험도 점수가 높은 순서대로 정렬
    sorted_results = sorted(
        results,
        key=lambda item: item["abuse_score"],
        reverse=True,
    )

    # 분석 결과 CSV 저장
    with open(
        file_path,
        "w",
        encoding="utf-8-sig",
        newline="",
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames,
        )

        writer.writeheader()
        writer.writerows(sorted_results)

    print(f"[SAVED] {file_path}")

def print_summary(results):
    """위험도별 분석 결과를 집계하고 출력한다."""

    # 위험도별 발생 건수 집계
    severity_counts = Counter(
        result["severity"]
        for result in results
    )

    # 위험도 출력 순서 정의
    severity_order = [
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
        "INFO",
    ]

    print("\n=== Threat Intelligence Summary ===")

    for severity in severity_order:
        count = severity_counts.get(severity, 0)
        print(f"{severity:<10}: {count}")

    print("-" * 40)
    print(f"Total      : {len(results)}")

def main():
    """IP 위협 정보 조회 및 예외 처리를 수행한다."""

    input_file = BASE_DIR / "data" / "sample_ips.csv"

    ips = load_ips(input_file)
    results = []

    # API Key 설정 여부 확인
    if not API_KEY:
        print("[ERROR] API Key is not configured.")
        return

    # 입력 순서를 유지하면서 중복 IP 제거
    unique_ips = list(dict.fromkeys(ips))

    duplicate_count = len(ips) - len(unique_ips)
    skipped_count = 0
    error_count = 0

    print(f"Total IPs: {len(ips)}")
    print(f"Unique IPs: {len(unique_ips)}")
    print(f"Duplicates removed: {duplicate_count}")
    print("-" * 60)

    for ip_address in unique_ips:

        # 유효하지 않거나 공개 조회 대상이 아닌 IP 제외
        if not is_valid_public_ip(ip_address):
            print(f"[SKIP] {ip_address} | Invalid or non-public IP")
            skipped_count += 1
            continue

        try:
            # 위협 정보 조회 및 정규화
            data = check_ip(ip_address)
            result = normalize_result(data)

            results.append(result)

            print(
                f"[{result['severity']}] "
                f"{result['ip_address']} | "
                f"Score: {result['abuse_score']} | "
                f"Country: {result['country']} | "
                f"Reports: {result['total_reports']}"
            )

        except requests.exceptions.Timeout:
            # API 응답 시간 초과
            print(f"[ERROR] {ip_address} | Request timeout")
            error_count += 1

        except requests.exceptions.HTTPError as error:
            # HTTP 상태 코드 확인
            status_code = (
                error.response.status_code
                if error.response is not None
                else None
            )

            error_count += 1

            if status_code == 429:
                print("[ERROR] API rate limit exceeded.")
                break

            elif status_code in (401, 403):
                print("[ERROR] API authentication or permission failed.")
                break

            else:
                print(
                    f"[ERROR] {ip_address} | "
                    f"HTTP {status_code}"
                )

        except requests.exceptions.RequestException:
            # 네트워크 연결 및 기타 HTTP 요청 오류
            print(f"[ERROR] {ip_address} | Request failed")
            error_count += 1

        except (KeyError, ValueError, TypeError):
            # JSON 응답 형식 및 필드 오류
            print(f"[ERROR] {ip_address} | Invalid API response")
            error_count += 1

    # 최종 분석 결과 집계
    unprocessed_count = (
        len(unique_ips)
        - len(results)
        - skipped_count
        - error_count
    )

    print("-" * 60)
    print(f"Successful: {len(results)}")
    print(f"Skipped: {skipped_count}")
    print(f"Errors: {error_count}")
    print(f"Unprocessed: {unprocessed_count}")

    # 분석 결과 저장 및 통계 출력
    output_file = BASE_DIR / "output" / "threat_results.csv"
    save_results(results, output_file)
    print_summary(results)

if __name__ == "__main__":
    main()