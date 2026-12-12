import csv
import json
import sys
import logging

from pathlib import Path
from collections import Counter


# 프로젝트 경로 설정
BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parent

PARSER_DIR = ROOT_DIR / "log-parser-normalizer"

# 기존 5번 프로젝트의 파서 모듈 재사용
sys.path.insert(0, str(PARSER_DIR))

from parser import parse_log, FIELDS


# 입력 및 출력 경로 설정
INPUT_FILE = BASE_DIR / "data" / "docker_syslog.jsonl"

OUTPUT_DIR = BASE_DIR / "output"

CSV_FILE = OUTPUT_DIR / "normalized_syslog.csv"
JSON_FILE = OUTPUT_DIR / "normalized_syslog.json"


# 기존 정규화 필드에 수집 메타데이터 추가
OUTPUT_FIELDS = [
    "received_at",
    "source_ip",
    "source_port",
    "protocol",
] + FIELDS


logging.basicConfig(
    level=logging.INFO,
    format="%(levelname)s | %(message)s",
)

logger = logging.getLogger(__name__)


def normalize_event(event):
    """수집 이벤트를 기존 파서로 정규화한다."""

    message = event.get("message")

    if not isinstance(message, str):
        return None

    # 기존 로그 정규화 엔진 호출
    normalized = parse_log(message)

    if normalized is None:
        return None

    # 수집 서버의 메타데이터 유지
    return {
        "received_at": event.get("received_at"),
        "source_ip": event.get("source_ip"),
        "source_port": event.get("source_port"),
        "protocol": event.get("protocol"),
        **normalized,
    }


def process_file(input_file):
    """JSONL 파일을 읽어 로그를 정규화한다."""

    results = []

    total = 0
    failed = 0

    with input_file.open(
        "r",
        encoding="utf-8-sig",
    ) as file:

        for line_number, line in enumerate(file, 1):

            if not line.strip():
                continue

            total += 1

            try:
                event = json.loads(line)

                if not isinstance(event, dict):
                    raise ValueError("Invalid event type")

                normalized = normalize_event(event)

                if normalized is None:
                    failed += 1
                    continue

                results.append(normalized)

            except (json.JSONDecodeError, ValueError):

                failed += 1

                logger.warning(
                    "Invalid event at line %s",
                    line_number,
                )

    return results, total, failed


def save_csv(results, output_file):
    """정규화 결과를 CSV로 저장한다."""

    output_file.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with output_file.open(
        "w",
        encoding="utf-8-sig",
        newline="",
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=OUTPUT_FIELDS,
        )

        writer.writeheader()
        writer.writerows(results)


def save_json(results, output_file):
    """정규화 결과를 JSON으로 저장한다."""

    output_file.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with output_file.open(
        "w",
        encoding="utf-8",
    ) as file:

        json.dump(
            results,
            file,
            ensure_ascii=False,
            indent=4,
        )


def print_summary(results, total, failed):
    """정규화 처리 결과를 출력한다."""

    protocol_counts = Counter(
        event["protocol"] for event in results
    )

    log_type_counts = Counter(
        event["log_type"] for event in results
    )

    action_counts = Counter(
        event["action"] for event in results
    )

    success_rate = (
        len(results) / total * 100
        if total else 0
    )

    print("\n=== Syslog Processing Summary ===")

    print(f"Total Events: {total}")
    print(f"Normalized: {len(results)}")
    print(f"Failed: {failed}")
    print(f"Success Rate: {success_rate:.2f}%")

    print("\n[Protocol]")

    for name, count in protocol_counts.items():
        print(f"{name}: {count}")

    print("\n[Log Type]")

    for name, count in log_type_counts.items():
        print(f"{name}: {count}")

    print("\n[Action]")

    for name, count in action_counts.items():
        print(f"{name}: {count}")


def main():
    """수집 로그 정규화 프로그램 실행."""

    if not INPUT_FILE.is_file():

        logger.error(
            "Input file not found: %s",
            INPUT_FILE,
        )

        raise SystemExit(1)

    try:
        results, total, failed = process_file(
            INPUT_FILE
        )

        save_csv(results, CSV_FILE)
        save_json(results, JSON_FILE)

        print_summary(results, total, failed)

        logger.info("CSV saved: %s", CSV_FILE)
        logger.info("JSON saved: %s", JSON_FILE)

    except (OSError, UnicodeError, csv.Error):

        logger.exception("Processing failed")

        raise SystemExit(1)


if __name__ == "__main__":
    main()
