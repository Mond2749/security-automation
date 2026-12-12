import csv

from pathlib import Path
from datetime import datetime
from collections import Counter
from html import escape
from string import Template


# 프로젝트 기본 경로
BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parent


# 보안 분석 결과 파일 경로 및 필수 필드
DATA_SOURCES = {
    "SIEM": {
        "path": ROOT_DIR / "auth-log-analyzer"
        / "output" / "alerts.csv",
        "required": {"detection_name", "severity"},
    },
    "THREAT_INTEL": {
        "path": ROOT_DIR / "ip-threat-intelligence"
        / "output" / "threat_results.csv",
        "required": {"ip_address", "severity"},
    },
    "DLP": {
        "path": ROOT_DIR / "sensitive-data-scanner"
        / "output" / "findings.csv",
        "required": {"data_type"},
    },
}


# 위험도 출력 순서
SEVERITY_LEVELS = [
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
    "INFO",
    "UNKNOWN",
]


def load_csv(file_path, required_fields):
    """CSV 파일을 읽고 필수 필드를 검증한다."""

    if not file_path.is_file():
        return {
            "status": "MISSING",
            "rows": [],
        }

    try:
        with file_path.open(
            encoding="utf-8-sig",
            newline="",
        ) as file:

            reader = csv.DictReader(file)

            # 필수 필드 존재 여부 확인
            fields = set(reader.fieldnames or [])

            if not required_fields.issubset(fields):
                return {
                    "status": "INVALID_SCHEMA",
                    "rows": [],
                }

            rows = list(reader)

        return {
            "status": "OK",
            "rows": rows,
        }

    except (OSError, UnicodeError, csv.Error):
        return {
            "status": "ERROR",
            "rows": [],
        }


def collect_data():
    """프로젝트별 보안 분석 결과를 수집한다."""

    collected = {}

    for source_name, config in DATA_SOURCES.items():

        result = load_csv(
            config["path"],
            config["required"],
        )

        collected[source_name] = result

        print(
            f"[{result['status']}] "
            f"{source_name}: "
            f"{len(result['rows'])} rows"
        )

    return collected


def normalize_severity(value):
    """위험도 표기를 표준화한다."""

    severity = (value or "").strip().upper()

    if severity in SEVERITY_LEVELS:
        return severity

    return "UNKNOWN"


def count_severity(rows):
    """위험도별 건수를 집계한다."""

    counts = Counter(
        normalize_severity(row.get("severity"))
        for row in rows
    )

    return {
        level: counts[level]
        for level in SEVERITY_LEVELS
    }


def build_summary(collected):
    """수집된 보안 데이터를 통합 집계한다."""

    siem_rows = collected["SIEM"]["rows"]
    threat_rows = collected["THREAT_INTEL"]["rows"]
    dlp_rows = collected["DLP"]["rows"]

    # SIEM 탐지 정책별 집계
    detection_counts = Counter(
        row.get("detection_name") or "UNKNOWN"
        for row in siem_rows
    )

    # DLP 개인정보 유형별 집계
    dlp_counts = Counter(
        row.get("data_type") or "UNKNOWN"
        for row in dlp_rows
    )

    # 데이터 수집 상태 확인
    source_status = {
        name: result["status"]
        for name, result in collected.items()
    }

    return {
        "generated_at": datetime.now().astimezone().isoformat(
            timespec="seconds"
        ),
        "source_status": source_status,

        # 프로젝트별 분석 건수
        "siem_total": len(siem_rows),
        "threat_total": len(threat_rows),
        "dlp_total": len(dlp_rows),

        # 위험도별 집계
        "siem_severity": count_severity(siem_rows),
        "threat_severity": count_severity(threat_rows),

        # 유형별 집계
        "detection_counts": dict(detection_counts),
        "dlp_counts": dict(dlp_counts),

        # 전체 데이터 수집 성공 여부
        "is_complete": all(
            status == "OK"
            for status in source_status.values()
        ),
    }


def print_summary(summary):
    """통합 보안 분석 결과를 출력한다."""

    print("\n=== Security Report Summary ===")
    print("-" * 45)

    print(f"Generated at : {summary['generated_at']}")
    print(f"SIEM alerts  : {summary['siem_total']}")
    print(f"Analyzed IPs : {summary['threat_total']}")
    print(f"DLP findings : {summary['dlp_total']}")

    print("\n[SIEM Severity]")

    for level, count in summary["siem_severity"].items():
        print(f"{level:<10}: {count}")

    print("\n[Threat Intelligence Severity]")

    for level, count in summary["threat_severity"].items():
        print(f"{level:<10}: {count}")

    print("\n[SIEM Detection Types]")

    for name, count in summary["detection_counts"].items():
        print(f"{name}: {count}")

    print("\n[DLP Detection Types]")

    for name, count in summary["dlp_counts"].items():
        print(f"{name:<10}: {count}")

    print("\n[Data Source Status]")

    for name, status in summary["source_status"].items():
        print(f"{name:<15}: {status}")

    if not summary["is_complete"]:
        print("\n[WARNING] Report data is incomplete.")

    print("-" * 45)

def render_count_table(counts):
    """통계 데이터를 HTML 테이블로 변환한다."""

    if not counts:
        return '<p class="muted">No records available.</p>'

    rows = []

    # 막대그래프의 최대값 계산
    max_count = max(counts.values()) or 1

    for name, count in counts.items():

        # 외부 데이터의 HTML 삽입 방지
        safe_name = escape(str(name))

        # 최대 건수 대비 비율 계산
        percentage = count / max_count * 100

        rows.append(f"""
            <tr>
                <td>{safe_name}</td>
                <td class="number">{count}</td>
                <td>
                    <div class="bar-track">
                        <div class="bar"
                             style="width: {percentage:.1f}%">
                        </div>
                    </div>
                </td>
            </tr>
        """)

    return f"""
        <table>
            <thead>
                <tr>
                    <th>Category</th>
                    <th>Count</th>
                    <th>Distribution</th>
                </tr>
            </thead>
            <tbody>
                {''.join(rows)}
            </tbody>
        </table>
    """

def render_status_table(source_status):
    """데이터 수집 상태를 HTML 테이블로 변환한다."""

    rows = []

    for name, status in source_status.items():

        safe_name = escape(str(name))
        safe_status = escape(str(status))

        css_class = (
            "status-ok"
            if status == "OK"
            else "status-error"
        )

        rows.append(f"""
            <tr>
                <td>{safe_name}</td>
                <td class="{css_class}">
                    {safe_status}
                </td>
            </tr>
        """)

    return f"""
        <table>
            <thead>
                <tr>
                    <th>Data Source</th>
                    <th>Status</th>
                </tr>
            </thead>
            <tbody>
                {''.join(rows)}
            </tbody>
        </table>
    """

def generate_report(summary, template_file, output_file):
    """보안 분석 통계를 HTML 보고서로 생성한다."""

    # HTML 템플릿 읽기
    template = Template(
        template_file.read_text(encoding="utf-8")
    )

    statuses = summary["source_status"]

    # 수집 실패와 실제 탐지 0건을 구분
    def display_total(source, key):
        if statuses[source] != "OK":
            return "N/A"

        return str(summary[key])

    def display_table(source, key):
        if statuses[source] != "OK":
            return (
                '<p class="muted">'
                'Data source unavailable.'
                '</p>'
            )

        return render_count_table(summary[key])

    # 데이터 수집 실패 시 경고 메시지 표시
    warning = ""

    if not summary["is_complete"]:
        warning = """
            <div class="warning">
                WARNING: Report data is incomplete.
                일부 보안 분석 결과가 누락되었습니다.
            </div>
        """

    # 템플릿 변수에 분석 결과 삽입
    html_content = template.substitute(
        generated_at=escape(summary["generated_at"]),

        warning=warning,

        siem_total=display_total("SIEM", "siem_total"),
        threat_total=display_total(
            "THREAT_INTEL", "threat_total"
        ),
        dlp_total=display_total("DLP", "dlp_total"),

        siem_severity_table=display_table(
            "SIEM", "siem_severity"
        ),

        threat_severity_table=display_table(
            "THREAT_INTEL", "threat_severity"
        ),

        detection_table=display_table(
            "SIEM", "detection_counts"
        ),

        dlp_table=display_table(
            "DLP", "dlp_counts"
        ),

        source_status_table=render_status_table(
            statuses
        ),
    )

    # 출력 디렉터리 생성
    output_file.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    # HTML 보고서 저장
    output_file.write_text(
        html_content,
        encoding="utf-8",
    )

    print(f"\n[SAVED] {output_file}")

def main():
    """통합 보안 보고서 생성을 수행한다."""

    print("=== Security Report Generator ===")
    print("-" * 45)

    collected = collect_data()
    summary = build_summary(collected)

    print_summary(summary)

    template_file = (
        BASE_DIR / "templates" / "report.html"
    )

    output_file = (
        BASE_DIR / "output" / "security_report.html"
    )

    try:
        generate_report(
            summary,
            template_file,
            output_file,
        )

    except (OSError, UnicodeError, KeyError, ValueError):
        print("[ERROR] Failed to generate HTML report.")
        raise SystemExit(1)


if __name__ == "__main__":
    main()