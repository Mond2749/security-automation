import re
import ipaddress
import logging
import csv
import json

from pathlib import Path
from datetime import datetime, timezone, timedelta
from collections import Counter


# 프로젝트 기본 경로
BASE_DIR = Path(__file__).resolve().parent

# 샘플 로그의 기준 연도 및 시간대
DEFAULT_YEAR = 2026
KST = timezone(timedelta(hours=9))


# 프로그램 실행 로그 설정
logging.basicConfig(
    level=logging.INFO,
    format="%(levelname)s | %(message)s",
)

logger = logging.getLogger(__name__)


# 공통 정규화 필드 정의
FIELDS = [
    "timestamp",
    "log_type",
    "hostname",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "username",
    "action",
    "original_action",
    "auth_method",
    "raw_log",
]


# 로그 유형별 정규표현식
FIREWALL_PATTERN = re.compile(
    r"date=(?P<date>\d{4}-\d{2}-\d{2}) "
    r"time=(?P<time>\d{2}:\d{2}:\d{2}) "
    r"srcip=(?P<src_ip>\S+) "
    r"dstip=(?P<dst_ip>\S+) "
    r"dstport=(?P<dst_port>\d+) "
    r"action=(?P<original_action>\S+)"
)


VPN_PATTERN = re.compile(
    r"(?P<date>\d{4}-\d{2}-\d{2}) "
    r"(?P<time>\d{2}:\d{2}:\d{2}) "
    r"user=(?P<username>\S+) "
    r"src=(?P<src_ip>\S+) "
    r"action=(?P<original_action>\S+)"
)


LINUX_AUTH_PATTERN = re.compile(
    r"(?P<date>[A-Za-z]{3}\s+\d{1,2}) "
    r"(?P<time>\d{2}:\d{2}:\d{2}) "
    r"(?P<hostname>\S+) "
    r"sshd\[\d+\]: "
    r"(?P<original_action>Failed|Accepted) "
    r"(?P<auth_method>password|publickey) "
    r"for (?:invalid user )?"
    r"(?P<username>\S+) "
    r"from (?P<src_ip>\S+) "
    r"port (?P<src_port>\d+) ssh2"
)


# 로그 유형별 Action 정규화 정책
ACTION_MAP = {
    "FIREWALL": {
        "accept": "allow",
        "allow": "allow",
        "deny": "deny",
        "drop": "deny",
    },
    "VPN": {
        "logon_deny": "deny",
        "network_access": "allow",
        "redirect_deny": "deny",
    },
    "LINUX_AUTH": {
        "accepted": "allow",
        "failed": "deny",
    },
}


# 로그 유형별 파싱 패턴 매핑
PARSERS = {
    "FIREWALL": FIREWALL_PATTERN,
    "VPN": VPN_PATTERN,
    "LINUX_AUTH": LINUX_AUTH_PATTERN,
}


def normalize_action(log_type, action):
    """원본 Action을 공통 Action으로 변환한다."""

    return ACTION_MAP.get(log_type, {}).get(
        action.strip().lower(),
        "unknown",
    )


def normalize_timestamp(date, time, log_type):
    """로그 시간을 ISO 8601 형식으로 변환한다."""

    if log_type == "LINUX_AUTH":

        timestamp = datetime.strptime(
            f"{DEFAULT_YEAR} {date} {time}",
            "%Y %b %d %H:%M:%S",
        )

    else:

        timestamp = datetime.strptime(
            f"{date} {time}",
            "%Y-%m-%d %H:%M:%S",
        )

    # 샘플 로그에 KST 시간대를 부여
    return timestamp.replace(
        tzinfo=KST
    ).isoformat(timespec="seconds")


def normalize_ip(value):
    """IP 주소를 검증하고 표준 형식으로 변환한다."""

    if not value:
        return None

    return str(ipaddress.ip_address(value))


def normalize_port(value):
    """포트 번호의 유효성을 검증한다."""

    if value is None:
        return None

    port = int(value)

    if not 0 <= port <= 65535:
        raise ValueError("Invalid port number")

    return port


def parse_log(raw_log):
    """로그 유형을 식별하고 공통 필드로 정규화한다."""

    raw_log = raw_log.strip()

    if not raw_log:
        return None

    for log_type, pattern in PARSERS.items():

        match = pattern.fullmatch(raw_log)

        if not match:
            continue

        # 정규표현식 추출 결과를 딕셔너리로 변환
        extracted = match.groupdict()

        # 공통 스키마 초기화
        normalized = dict.fromkeys(FIELDS, None)

        try:
            normalized.update({
                "timestamp": normalize_timestamp(
                    extracted["date"],
                    extracted["time"],
                    log_type,
                ),

                "log_type": log_type,

                "hostname": extracted.get("hostname"),

                "src_ip": normalize_ip(
                    extracted.get("src_ip")
                ),

                "dst_ip": normalize_ip(
                    extracted.get("dst_ip")
                ),

                "src_port": normalize_port(
                    extracted.get("src_port")
                ),

                "dst_port": normalize_port(
                    extracted.get("dst_port")
                ),

                "username": extracted.get("username"),

                "action": normalize_action(
                    log_type,
                    extracted["original_action"],
                ),

                "original_action": extracted["original_action"],

                "auth_method": extracted.get("auth_method"),

                "raw_log": raw_log,
            })

            return normalized

        except ValueError:
            logger.warning(
                "Invalid field value: %s",
                log_type,
            )

            return None

    logger.warning("Unsupported log format")

    return None


def load_logs(input_dir):
    """로그 파일을 읽고 정규화 결과를 수집한다."""

    results = []

    total_count = 0
    failed_count = 0
    file_errors = 0

    for file_path in sorted(input_dir.glob("*.log")):

        logger.info("Processing: %s", file_path.name)

        try:
            with file_path.open(
                encoding="utf-8-sig"
            ) as file:

                for line in file:

                    if not line.strip():
                        continue

                    total_count += 1

                    normalized = parse_log(line)

                    if normalized is None:
                        failed_count += 1
                        continue

                    results.append(normalized)

        except (OSError, UnicodeError):

            file_errors += 1

            logger.error(
                "Failed to read: %s",
                file_path.name,
            )

    return results, total_count, failed_count, file_errors


def print_summary(
    results,
    total_count,
    failed_count,
    file_errors,
):
    """로그 정규화 처리 결과를 출력한다."""

    type_counts = Counter(
        row["log_type"]
        for row in results
    )

    action_counts = Counter(
        row["action"]
        for row in results
    )

    success_rate = (
        len(results) / total_count * 100
        if total_count
        else 0
    )

    print("\n=== Log Parser Summary ===")
    print("-" * 40)

    print(f"Total Logs    : {total_count}")
    print(f"Parsed Logs   : {len(results)}")
    print(f"Failed Logs   : {failed_count}")
    print(f"File Errors   : {file_errors}")
    print(f"Success Rate  : {success_rate:.2f}%")

    print("\n[Log Types]")

    for name, count in type_counts.items():
        print(f"{name:<15}: {count}")

    print("\n[Actions]")

    for name, count in action_counts.items():
        print(f"{name:<15}: {count}")

    print("-" * 40)

def save_csv(results, output_file):
    """정규화된 로그를 CSV 파일로 저장한다."""

    # 출력 디렉터리 생성
    output_file.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with output_file.open(
        mode="w",
        encoding="utf-8-sig",
        newline="",
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=FIELDS,
        )

        # 필드명 및 정규화 결과 저장
        writer.writeheader()
        writer.writerows(results)

    logger.info("CSV saved: %s", output_file.name)

def save_json(results, output_file):
    """정규화된 로그를 JSON 파일로 저장한다."""

    output_file.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with output_file.open(
        mode="w",
        encoding="utf-8",
    ) as file:

        json.dump(
            results,
            file,
            ensure_ascii=False,
            indent=4,
        )

    logger.info("JSON saved: %s", output_file.name)

def main():
    """로그 파싱 및 정규화를 수행한다."""

    input_dir = BASE_DIR / "data"
    output_dir = BASE_DIR / "output"

    if not input_dir.is_dir():
        logger.error("Input directory not found")
        raise SystemExit(1)

    results, total, failed, file_errors = load_logs(
        input_dir
    )

    print_summary(
        results,
        total,
        failed,
        file_errors,
    )

    # 파일 읽기 오류가 발생한 경우 불완전한 결과 경고
    if file_errors:
        logger.warning("Output data may be incomplete")

    # CSV 및 JSON 결과 저장
    try:
        save_csv(
            results,
            output_dir / "normalized_logs.csv",
        )

        save_json(
            results,
            output_dir / "normalized_logs.json",
        )

    except (OSError, UnicodeError, ValueError, TypeError):
        logger.error("Failed to save normalized logs")
        raise SystemExit(1)

    logger.info("Log normalization completed")

    if file_errors:
        raise SystemExit(1)


if __name__ == "__main__":
    main()