import re
import csv

from pathlib import Path
from datetime import datetime
from collections import Counter


# 프로젝트 기본 경로
BASE_DIR = Path(__file__).resolve().parent


# 개인정보 유형별 정규표현식
PATTERNS = {
    "RRN": re.compile(
        r"(?<!\d)\d{6}-[1-4]\d{6}(?!\d)"
    ),
    "PHONE": re.compile(
        r"(?<!\d)010-\d{4}-\d{4}(?!\d)"
    ),
    "EMAIL": re.compile(
        r"[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,}"
    ),
    "CARD": re.compile(
        r"(?<!\d)\d{4}-\d{4}-\d{4}-\d{4}(?!\d)"
    ),
}


def validate_rrn(value):
    """주민등록번호의 생년월일 유효성을 검증한다."""

    digits = value.replace("-", "")

    # 주민등록번호 뒷자리 첫 숫자로 출생 세기 구분
    century_map = {
        "1": "19",
        "2": "19",
        "3": "20",
        "4": "20",
    }

    century = century_map.get(digits[6])

    if not century:
        return False

    birth_date = century + digits[:6]

    try:
        # 실제 존재하는 날짜인지 검증
        parsed_date = datetime.strptime(
            birth_date,
            "%Y%m%d",
        ).date()

        # 미래 생년월일 제외
        return parsed_date <= datetime.now().date()

    except ValueError:
        return False


def validate_card(value):
    """Luhn 알고리즘으로 카드번호 체크섬을 검증한다."""

    digits = value.replace("-", "")

    if len(digits) != 16 or not digits.isdigit():
        return False

    total = 0

    # 오른쪽부터 숫자를 역순으로 처리
    for index, digit in enumerate(reversed(digits)):
        number = int(digit)

        # 오른쪽에서 두 번째 숫자부터 두 배 처리
        if index % 2 == 1:
            number *= 2

            if number > 9:
                number -= 9

        total += number

    return total % 10 == 0


def mask_value(data_type, value):
    """개인정보 유형에 따라 원본 데이터를 마스킹한다."""

    if data_type == "RRN":
        return "******-*******"

    if data_type == "PHONE":
        return "010-****-****"

    if data_type == "EMAIL":
        return "***@***"

    if data_type == "CARD":
        return "****-****-****-****"

    return "***"


def scan_text(text):
    """텍스트에서 개인정보를 탐지하고 검증한다."""

    findings = []

    # 텍스트를 한 줄씩 분석
    for line_number, line in enumerate(
        text.splitlines(),
        start=1,
    ):

        # 개인정보 유형별 패턴 탐지
        for data_type, pattern in PATTERNS.items():

            for match in pattern.finditer(line):
                value = match.group()

                # 주민등록번호 날짜 검증
                if data_type == "RRN":
                    if not validate_rrn(value):
                        continue

                # 카드번호 체크섬 검증
                if data_type == "CARD":
                    if not validate_card(value):
                        continue

                # 원본 개인정보 대신 마스킹 결과 저장
                findings.append({
                    "line_number": line_number,
                    "data_type": data_type,
                    "masked_value": mask_value(
                        data_type,
                        value,
                    ),
                })

    return findings

def scan_files(input_dir):
    """디렉터리 내 텍스트 파일을 일괄 분석한다."""

    all_findings = []
    scanned_count = 0
    error_count = 0

    # 하위 디렉터리를 포함한 TXT 파일 검색
    for file_path in sorted(input_dir.rglob("*.txt")):

        try:
            text = file_path.read_text(
                encoding="utf-8-sig"
            )

            findings = scan_text(text)

            # 탐지 결과에 파일 경로 추가
            for finding in findings:
                finding["file_name"] = str(
                    file_path.relative_to(input_dir)
                )

            all_findings.extend(findings)
            scanned_count += 1

            print(
                f"[SCAN] {file_path.name} | "
                f"Findings: {len(findings)}"
            )

        except (OSError, UnicodeError):
            error_count += 1
            print(f"[ERROR] {file_path.name}")

    return all_findings, scanned_count, error_count

def save_findings(findings, output_file):
    """개인정보 탐지 결과를 CSV 파일로 저장한다."""

    # 출력 디렉터리가 없으면 생성
    output_file.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    fieldnames = [
        "file_name",
        "line_number",
        "data_type",
        "masked_value",
    ]

    with output_file.open(
        "w",
        encoding="utf-8-sig",
        newline="",
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames,
        )

        writer.writeheader()
        writer.writerows(findings)

    print(f"[SAVED] {output_file}")

def print_summary(findings, scanned_count, error_count):
    """개인정보 탐지 결과를 유형별로 집계한다."""

    counts = Counter(
        finding["data_type"]
        for finding in findings
    )

    print("\n=== Scan Summary ===")
    print("-" * 40)

    print(f"Scanned files : {scanned_count}")
    print(f"Failed files  : {error_count}")
    print(f"Total findings: {len(findings)}")

    print("-" * 40)

    for data_type in PATTERNS:
        print(
            f"{data_type:<10}: "
            f"{counts[data_type]}"
        )

    print("-" * 40)

def main():
    """개인정보 일괄 탐지 및 결과 저장을 수행한다."""

    input_dir = BASE_DIR / "data"

    output_file = (
        BASE_DIR / "output" / "findings.csv"
    )

    print("=== Sensitive Data Scanner ===")
    print("-" * 40)

    # 분석 대상 디렉터리 확인
    if not input_dir.is_dir():
        print("[ERROR] Input directory not found.")
        return

    # 개인정보 일괄 탐지
    findings, scanned_count, error_count = scan_files(
        input_dir
    )

    # 탐지 결과 저장
    save_findings(findings, output_file)

    # 통계 출력
    print_summary(
        findings,
        scanned_count,
        error_count,
    )


if __name__ == "__main__":
    main()